use std::{fs, path::Path, sync::Arc};

use hermes::{
	Error, Result, access,
	app::{self, Event, Publish},
	bundle, enc,
	guard::{Finding, Level},
	keyring,
	proxy::Upstream,
	stage, tor,
};

use crate::{Cli, guarded, open_home, passphrase};

pub struct Build<'a> {
	pub run: &'a str,
	pub out: &'a str,
	pub force: bool,
	pub seq: Option<u64>,
}

fn print_findings(findings: &[Finding]) -> usize {
	let mut sorted: Vec<_> = findings.iter().collect();
	sorted.sort_by_key(|f| (std::cmp::Reverse(f.level), &f.path, f.line));
	for f in &sorted {
		eprintln!("{f}");
	}
	sorted.iter().filter(|f| f.level == Level::Warn).count()
}

pub fn check(site: &Path) -> Result<()> {
	let staged = stage::collect(site)?;
	let warns = print_findings(&staged.findings);
	let (files, bytes) = (staged.files.len(), staged.bytes());
	println!("{files} files, {bytes} bytes after cleaning, {warns} warning(s)");
	if warns > 0 {
		return Err(Error::bad("warnings found"));
	}
	Ok(())
}

pub fn build(cli: &Cli, site: &Path, opts: &Build) -> Result<()> {
	let home = open_home(cli)?;
	home.hostname()?;
	let folder = app::prepare(&home, site, opts.run, opts.out)?;
	let staged = stage::collect(&folder)?;
	let warns = print_findings(&staged.findings);
	if warns > 0 && !opts.force {
		return Err(Error::bad(format!(
			"{warns} warning(s); fix them or rerun with --force"
		)));
	}
	let pass = passphrase(cli, false)?;
	let key = guarded(&home, &pass, || keyring::sign_key(&home, &pass))?;
	let seq = app::build(&home, &staged, opts.seq, &key)?;
	println!(
		"staged {} files, {} bytes, seq {seq}",
		staged.files.len(),
		staged.bytes()
	);
	Ok(())
}

/* Prints progress as it changes and the address once the site is up. */
fn narrate(host: String) -> impl FnMut(Event) {
	let mut seen = 0;
	move |event| match event {
		Event::Mirror(origin) => eprintln!("note: serving a mirror of {origin}"),
		Event::Connecting(pct) if pct > seen => {
			eprintln!("connecting to Tor: {pct}%");
			seen = pct;
		}
		Event::Connecting(_) => {}
		Event::Connected => eprintln!("connected; announcing the address to the network"),
		Event::Online => {
			println!("published at http://{host}/");
			println!("Press Ctrl-C to stop.");
		}
	}
}

/* Resolves on Ctrl-C, and on SIGTERM where that signal exists. */
async fn interrupted() {
	#[cfg(unix)]
	{
		use tokio::signal::unix::{SignalKind, signal};
		if let Ok(mut term) = signal(SignalKind::terminate()) {
			tokio::select! {
				_ = tokio::signal::ctrl_c() => {}
				_ = term.recv() => {}
			}
			return;
		}
	}
	let _ = tokio::signal::ctrl_c().await;
}

pub async fn publish(cli: &Cli, tor_bin: &Path, proxy: Option<&str>, tcp: bool) -> Result<()> {
	let home = open_home(cli)?;
	let host = home.hostname()?;
	let upstream = proxy.map(Upstream::parse).transpose()?;
	/* before the passphrase is asked for, not after */
	if upstream.is_none() && !home.bundle().exists() {
		return Err(Error::bad(
			"no site is staged; run `hermes build <site>` first",
		));
	}
	let tor_bin = tor::locate(Some(tor_bin))
		.ok_or_else(|| Error::Tor(format!("no tor binary at {}", tor_bin.display())))?;
	if let Some(up) = &upstream {
		eprintln!(
			"relaying {}; what that app sends out itself does not go through Tor",
			{ up.authority() }
		);
	}
	let pass = passphrase(cli, false)?;
	let keys = guarded(&home, &pass, || keyring::unlock(&home, &pass))?;
	let access = access::load(&home, &keys.signer)?;
	if !access.invites.is_empty() {
		eprintln!("invite-only: {} invite(s)", access.invites.len());
	}
	if access.phrase.is_some() {
		eprintln!("visitors are asked for the phrase");
	}
	let on = narrate(host);
	let job = Publish {
		home: &home,
		tor_bin: &tor_bin,
		key: keys.onion,
		upstream,
		access,
		tcp,
		shelf: Arc::default(),
	};
	app::publish(job, on, interrupted()).await
}

pub fn verify(manifest: &Path, key: Option<&str>) -> Result<()> {
	if fs::metadata(manifest)?.len() > bundle::MAX_MANIFEST as u64 {
		return Err(Error::bad("manifest is too large"));
	}
	let (m, signer) = bundle::open(&fs::read(manifest)?)?;
	if let Some(want) = key {
		let want = enc::unhex(&want.to_ascii_lowercase());
		if want.as_deref() != Some(&signer[..]) {
			return Err(Error::Sig);
		}
	}
	println!("signature    valid");
	println!("signing key  {}", enc::hex(&signer));
	println!("origin       {}", m.origin);
	println!("bundle       seq {}, {} files", m.seq, m.files.len());
	if key.is_none() {
		println!("Compare the signing key with one you got from the author some other way.");
	}
	Ok(())
}
