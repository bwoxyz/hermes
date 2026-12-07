use std::{
	path::{Path, PathBuf},
	sync::Arc,
	time::Duration,
};

use ed25519_dalek::SigningKey;

use crate::{
	Error, Result,
	access::Access,
	bundle,
	home::{self, Home},
	net::Listener,
	onion::Key,
	prep,
	proxy::{Proxy, Upstream},
	serve::{self, Origin, Shelf, Site},
	stage::{self, Staged},
	tor::Tor,
};

/* The steps shared by the command line and the desktop app. */

const POLL: Duration = Duration::from_secs(1);
const ANNOUNCE_POLLS: u32 = 180;

pub enum Event {
	Mirror(String),
	Connecting(u8),
	/* tor has its circuits; the address is not findable yet */
	Connected,
	/* a directory holds the descriptor: visitors can reach the site */
	Online,
}

/* `upstream` set means relaying a running app instead of serving the staged site. */
pub struct Publish<'a> {
	pub home: &'a Home,
	pub tor_bin: &'a Path,
	pub key: Key,
	pub upstream: Option<Upstream>,
	/* who may open the site; the default is everyone */
	pub access: Access,
	/* loopback TCP instead of unix sockets; Windows uses TCP whatever this says */
	pub tcp: bool,
	pub shelf: Arc<Shelf>,
}

/* Puts a freshly staged site on air without touching tor. */
pub fn reload(home: &Home, shelf: &Shelf) -> Result<()> {
	let (_, files) = stage::load(&home.bundle(), &home.signer()?)?;
	shelf.set(Origin::Site(Site::new(&home.hostname()?, files)));
	Ok(())
}

/* Runs the site's build command, if it has one, and returns the folder to publish. */
pub fn prepare(home: &Home, site: &Path, cmd: &str, out: &str) -> Result<PathBuf> {
	if !cmd.trim().is_empty() {
		home::mkdir_inside(&home.run())?;
		prep::run(site, cmd, &home.run().join("build.log"))?;
	}
	prep::output(site, out)
}

/* Signs `staged` and makes it the site that `publish` serves. Returns its sequence number. */
pub fn build(home: &Home, staged: &Staged, seq: Option<u64>, key: &SigningKey) -> Result<u64> {
	let seq = match seq {
		Some(n) => n,
		None => stage::next_seq(&home.bundle(), &home.signer()?)?,
	};
	let blob = bundle::sign(&staged.manifest(seq, &home.hostname()?), key)?;
	stage::write(&home.bundle(), &staged.files, &blob)?;
	Ok(seq)
}

async fn origin(job: &Publish<'_>, host: &str, on: &mut impl FnMut(Event)) -> Result<Origin> {
	if let Some(up) = &job.upstream {
		/* better to fail now than to publish an address that only answers 502 */
		up.connect()
			.await
			.map_err(|_| Error::NoUpstream(up.authority().to_string()))?;
		return Ok(Origin::Proxy(Proxy::new(host, up.clone())));
	}
	let (manifest, files) = stage::load(&job.home.bundle(), &job.home.signer()?)?;
	if manifest.origin != host {
		on(Event::Mirror(manifest.origin.clone()));
	}
	Ok(Origin::Site(Site::new(host, files)))
}

/* Serves until `stop` resolves or tor dies. */
pub async fn publish(
	job: Publish<'_>,
	mut on: impl FnMut(Event),
	stop: impl Future<Output = ()>,
) -> Result<()> {
	let host = job.home.hostname()?;
	if job.key.address() != host {
		return Err(Error::bad("onion key does not match the hostname file"));
	}
	let shelf = job.shelf.clone();
	shelf.set(origin(&job, &host, &mut on).await?);
	shelf.set_gate(job.access.phrase.as_deref());
	home::mkdir_inside(&job.home.run())?;
	let listener = Listener::bind(&job.home.run(), job.tcp).await?;
	let target = listener.target()?;
	let web = tokio::spawn(serve::run(shelf.clone(), listener));
	let mut tor = None;
	let end = tokio::select! {
		r = announce(job, &target, &mut tor, &mut on) => r,
		() = stop => Ok(()),
	};
	if let Some(tor) = tor {
		tor.shutdown().await;
	}
	/* waiting for the task to end is what closes the listener and removes its socket */
	web.abort();
	let _ = web.await;
	shelf.clear();
	shelf.set_gate(None);
	end
}

/* The tor handle goes into `slot` so the caller can shut it down after a stop. */
async fn announce(
	job: Publish<'_>,
	target: &str,
	slot: &mut Option<Tor>,
	on: &mut impl FnMut(Event),
) -> Result<()> {
	let tor = slot.insert(Tor::start(job.tor_bin, &job.home.run(), job.tcp).await?);
	tor.watch_uploads(true).await?;
	tor.add_onion(&job.key, target, &job.access.clients())
		.await?;
	drop(job);
	connected(tor, on).await?;
	on(Event::Connected);
	announced(tor).await?;
	on(Event::Online);
	let status = tor.wait().await?;
	Err(Error::Tor(format!("exited ({status}); see run/tor.log")))
}

async fn connected(tor: &mut Tor, on: &mut impl FnMut(Event)) -> Result<()> {
	loop {
		let pct = tor.bootstrap().await?;
		on(Event::Connecting(pct));
		if pct >= 100 {
			return Ok(());
		}
		tokio::time::sleep(POLL).await;
	}
}

async fn announced(tor: &mut Tor) -> Result<()> {
	/* if no upload is ever reported, carry on rather than hang here */
	for _ in 0..ANNOUNCE_POLLS {
		if tor.announced().await? {
			break;
		}
		tokio::time::sleep(POLL).await;
	}
	/* unread events would pile up in the connection for as long as the site runs */
	tor.watch_uploads(false).await
}

#[cfg(test)]
mod tests {
	use std::fs;

	use super::*;
	use crate::{
		guard::Level,
		keyring,
		vanity::{Prefix, Progress},
	};

	const PASS: &str = "hunter2-hunter2";

	#[test]
	fn build_counts_up() {
		let dir = home::scratch("app");
		let home = Home::open(&dir).unwrap();
		let prefix = Prefix::parse("").unwrap();
		let keys = keyring::create(&home, &prefix, 1, PASS, &Progress::default())
			.unwrap()
			.unwrap();
		let site = home::scratch("app-site");
		fs::write(site.join("index.html"), "<h1>hi</h1>").unwrap();
		let staged = stage::collect(&site).unwrap();
		assert!(staged.findings.iter().all(|f| f.level == Level::Info));
		assert_eq!(build(&home, &staged, None, &keys.signer).unwrap(), 1);
		assert_eq!(build(&home, &staged, None, &keys.signer).unwrap(), 2);
		assert_eq!(build(&home, &staged, Some(9), &keys.signer).unwrap(), 9);
		let (manifest, files) = stage::load(&home.bundle(), &home.signer().unwrap()).unwrap();
		assert_eq!((manifest.seq, files.len()), (9, 1));
		fs::remove_dir_all(dir).unwrap();
		fs::remove_dir_all(site).unwrap();
	}

	#[cfg(unix)]
	#[test]
	fn prepare_builds_then_points_at_output() {
		let dir = home::scratch("app");
		let home = Home::open(&dir).unwrap();
		let site = home::scratch("app-site");
		assert_eq!(prepare(&home, &site, "", "").unwrap(), site);
		assert_eq!(
			prepare(&home, &site, "mkdir dist", "dist").unwrap(),
			site.join("dist")
		);
		assert!(prepare(&home, &site, "mkdir dist", "dist").is_err());
		assert!(prepare(&home, &site, "", "../..").is_err());
		fs::remove_dir_all(dir).unwrap();
		fs::remove_dir_all(site).unwrap();
	}
}
