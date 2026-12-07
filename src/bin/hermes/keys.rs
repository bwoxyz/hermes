use std::{
	fs,
	path::Path,
	sync::atomic::Ordering::Relaxed,
	time::{Duration, Instant},
};

use hermes::{
	Error, Result, enc, home,
	keyring::{self, Keys},
	stage,
	vanity::{Prefix, Progress},
};

use crate::{Cli, ask, guarded, open_home, passphrase};

fn show(keys: &Keys) {
	println!("address      {}", keys.onion.address());
	println!(
		"signing key  {}",
		enc::hex(keys.signer.verifying_key().as_bytes())
	);
	println!("Run `hermes backup <file>` and keep the file somewhere else. Without the");
	println!("keys and the passphrase, the address is gone for good.");
}

pub fn init(cli: &Cli, prefix: &str, threads: Option<usize>) -> Result<()> {
	let home = open_home(cli)?;
	let prefix = Prefix::parse(prefix)?;
	let pass = passphrase(cli, true)?;
	let cores = std::thread::available_parallelism().map_or(1, usize::from);
	let threads = threads.unwrap_or(cores).clamp(1, cores);
	let progress = Progress::default();
	let started = Instant::now();
	let keys = std::thread::scope(|s| {
		let job = s.spawn(|| keyring::create(&home, &prefix, threads, &pass, &progress));
		while !job.is_finished() {
			std::thread::sleep(Duration::from_millis(200));
			report(&prefix, &progress, started);
		}
		job.join()
			.map_err(|_| Error::bad("key creation panicked"))?
	})?;
	eprintln!();
	show(&keys.ok_or_else(|| Error::bad("search stopped without a key"))?);
	Ok(())
}

fn report(prefix: &Prefix, progress: &Progress, started: Instant) {
	let tries = progress.tries.load(Relaxed) as f64;
	if prefix.expected_tries() < 1e5 || tries == 0.0 {
		return;
	}
	let rate = tries / started.elapsed().as_secs_f64();
	eprint!(
		"\rsearching: {:.1}M keys tried, {:.0}k/s, typical search takes {}   ",
		tries / 1e6,
		rate / 1e3,
		span(prefix.expected_tries() / rate)
	);
}

fn span(secs: f64) -> String {
	match secs {
		s if s < 120.0 => format!("{s:.0}s"),
		s if s < 7200.0 => format!("{:.0}min", s / 60.0),
		s if s < 172_800.0 => format!("{:.0}h", s / 3600.0),
		s if s < 63_072_000.0 => format!("{:.0} days", s / 86_400.0),
		s => format!("{:.0} years", s / 31_536_000.0),
	}
}

pub fn info(cli: &Cli) -> Result<()> {
	let home = open_home(cli)?;
	let pinned = home.signer()?;
	println!("address      {}", home.hostname()?);
	println!("signing key  {}", enc::hex(&pinned));
	match stage::read_manifest(&home.bundle(), &pinned) {
		Ok(m) => println!("bundle       seq {}, {} files", m.seq, m.files.len()),
		Err(_) => println!("bundle       none staged; run `hermes build <site>`"),
	}
	Ok(())
}

pub fn backup(cli: &Cli, file: &Path) -> Result<()> {
	let blob = keyring::backup(&open_home(cli)?)?;
	home::write_private(file, &blob)?;
	println!(
		"wrote {}; it opens only with your passphrase",
		file.display()
	);
	Ok(())
}

pub fn restore(cli: &Cli, file: &Path) -> Result<()> {
	let home = open_home(cli)?;
	let keys = keyring::restore(&home, &fs::read(file)?, &passphrase(cli, false)?)?;
	println!("restored {}", keys.onion.address());
	Ok(())
}

pub fn passwd(cli: &Cli, new_file: Option<&Path>) -> Result<()> {
	let home = open_home(cli)?;
	let old = ask(cli.pass_file.as_deref(), "Current passphrase", false)?;
	let new = ask(new_file, "New passphrase", true)?;
	guarded(&home, &old, || keyring::rekey(&home, &old, &new))?;
	println!("passphrase changed; backups made earlier still use the old one");
	Ok(())
}

pub fn adopt(cli: &Cli, tor_dir: &Path) -> Result<()> {
	let home = open_home(cli)?;
	let keys = keyring::adopt(&home, tor_dir, &passphrase(cli, true)?)?;
	show(&keys);
	println!("Stop the old service before publishing here: two servers on one");
	println!("address take turns answering.");
	Ok(())
}

pub fn export_tor(cli: &Cli, dir: &Path) -> Result<()> {
	let home = open_home(cli)?;
	let pass = passphrase(cli, false)?;
	guarded(&home, &pass, || keyring::onion_key(&home, &pass))?.export_tor(dir)?;
	eprintln!(
		"warning: {} now holds the onion key unencrypted",
		dir.display()
	);
	Ok(())
}

pub fn duress(cli: &Cli, clear: bool, file: Option<&Path>) -> Result<()> {
	let home = open_home(cli)?;
	let pass = ask(cli.pass_file.as_deref(), "Current passphrase", false)?;
	if clear {
		guarded(&home, &pass, || hermes::duress::clear(&home, &pass))?;
		println!("duress passphrase removed");
		return Ok(());
	}
	let word = ask(file, "Duress passphrase", true)?;
	guarded(&home, &pass, || hermes::duress::set(&home, &pass, &word))?;
	println!("Set. Entering it where the passphrase is asked erases this home at once.");
	println!("Backups stored elsewhere and the site's own folder are not touched.");
	Ok(())
}

pub fn reset(cli: &Cli, yes: bool) -> Result<()> {
	let home = open_home(cli)?;
	let word = home
		.hostname()
		.map_or("reset".into(), |h| h.chars().take(6).collect::<String>());
	if !yes {
		eprintln!("This erases the keys, the staged site and the settings in");
		eprintln!(
			"{}. Without a backup and its passphrase, the",
			home.root().display()
		);
		eprintln!("address is gone for good. Stop `hermes serve` first if it is running.");
		eprint!("Type {word} to go on: ");
		let mut line = String::new();
		std::io::stdin().read_line(&mut line)?;
		if line.trim() != word {
			return Err(Error::bad("nothing was erased"));
		}
	}
	keyring::wipe(&home)?;
	println!("erased");
	Ok(())
}
