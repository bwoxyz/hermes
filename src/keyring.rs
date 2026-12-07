use std::{
	fs,
	io::{self, Write},
	path::Path,
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
	Error, Result,
	access::{self, Access},
	duress,
	home::{self, Home},
	onion::Key,
	vanity::{self, Prefix, Progress},
	vault::{self, Cost},
};

pub const MIN_PASS: usize = 8;
const BACKUP_MAGIC: &[u8; 8] = b"HERMESK1";
const MAX_BACKUP: usize = 64 << 10;

pub struct Keys {
	pub onion: Key,
	pub signer: SigningKey,
}

/* Both vaults stay encrypted inside a backup, so the file is safe to store anywhere. */
#[derive(Serialize, Deserialize)]
struct Backup {
	hostname: String,
	signer: [u8; 32],
	onion: Vec<u8>,
	sign: Vec<u8>,
}

pub fn has_keys(home: &Home) -> bool {
	home.onion_vault().exists() || home.sign_vault().exists()
}

fn must_be_empty(home: &Home) -> Result<()> {
	if has_keys(home) {
		return Err(Error::HasKeys);
	}
	Ok(())
}

fn check_pass(pass: &str) -> Result<()> {
	if pass.chars().count() < MIN_PASS {
		return Err(Error::WeakPass);
	}
	Ok(())
}

fn seal(home: &Home, keys: &Keys, pass: &str) -> Result<()> {
	let sign = vault::seal(
		"sign",
		pass.as_bytes(),
		keys.signer.as_bytes(),
		Cost::DEFAULT,
	)?;
	let onion = vault::seal("onion", pass.as_bytes(), keys.onion.secret(), Cost::DEFAULT)?;
	home::write_private(&home.sign_vault(), &sign)?;
	home::write_private(&home.onion_vault(), &onion)?;
	Ok(())
}

/* Pairs an onion key with a fresh signing key and stores both. */
fn install(home: &Home, onion: Key, pass: &str) -> Result<Keys> {
	let mut seed = Zeroizing::new([0u8; 32]);
	getrandom::fill(seed.as_mut_slice())
		.map_err(|e| Error::bad(format!("system random source failed: {e}")))?;
	let keys = Keys {
		onion,
		signer: SigningKey::from_bytes(&seed),
	};
	seal(home, &keys, pass)?;
	home.set_hostname(&keys.onion.address())?;
	home.set_signer(keys.signer.verifying_key().as_bytes())?;
	duress::disarm(home)?;
	Ok(keys)
}

/* Returns None when the search was cancelled through `progress.stop`. */
pub fn create(
	home: &Home,
	prefix: &Prefix,
	threads: usize,
	pass: &str,
	progress: &Progress,
) -> Result<Option<Keys>> {
	must_be_empty(home)?;
	check_pass(pass)?;
	let Some(onion) = vanity::search(prefix, threads, progress)? else {
		return Ok(None);
	};
	install(home, onion, pass).map(Some)
}

/* Takes over the address of an existing Tor onion service from its HiddenServiceDir. */
pub fn adopt(home: &Home, tor_dir: &Path, pass: &str) -> Result<Keys> {
	must_be_empty(home)?;
	check_pass(pass)?;
	install(home, Key::import_tor(tor_dir)?, pass)
}

fn open_onion(blob: &[u8], pass: &str, hostname: &str) -> Result<Key> {
	let secret = vault::open("onion", pass.as_bytes(), blob)?;
	let secret: &[u8; 64] = secret
		.as_slice()
		.try_into()
		.map_err(|_| Error::bad("vault holds no onion key"))?;
	let key = Key::from_secret(secret)?;
	if key.address() != hostname {
		return Err(Error::bad("onion key does not match the recorded address"));
	}
	Ok(key)
}

fn open_sign(blob: &[u8], pass: &str, signer: &[u8; 32]) -> Result<SigningKey> {
	let seed = vault::open("sign", pass.as_bytes(), blob)?;
	let seed: &[u8; 32] = seed
		.as_slice()
		.try_into()
		.map_err(|_| Error::bad("vault holds no signing key"))?;
	let key = SigningKey::from_bytes(seed);
	if key.verifying_key().as_bytes() != signer {
		return Err(Error::bad(
			"signing key does not match the recorded public key",
		));
	}
	Ok(key)
}

pub fn onion_key(home: &Home, pass: &str) -> Result<Key> {
	open_onion(&fs::read(home.onion_vault())?, pass, &home.hostname()?)
}

pub fn sign_key(home: &Home, pass: &str) -> Result<SigningKey> {
	open_sign(&fs::read(home.sign_vault())?, pass, &home.signer()?)
}

pub fn unlock(home: &Home, pass: &str) -> Result<Keys> {
	let keys = Keys {
		onion: onion_key(home, pass)?,
		signer: sign_key(home, pass)?,
	};
	/* homes made before the duress file existed get an unarmed one */
	if !home.duress_file().exists() {
		duress::disarm(home)?;
	}
	/* likewise an empty access list, so having the file says nothing */
	if !home.access_file().exists() {
		access::save(home, &keys.signer, &Access::default())?;
	}
	Ok(keys)
}

/* Re-encrypts both vaults under a new passphrase. Old backups keep the old one. */
pub fn rekey(home: &Home, old: &str, new: &str) -> Result<()> {
	/* the old one first: a duress passphrase typed here must fail as `Auth`, whatever `new` is */
	let keys = unlock(home, old)?;
	check_pass(new)?;
	/* otherwise the next unlock would erase the home it was meant to open */
	if duress::matches(home, new) {
		return Err(Error::bad("that is the duress passphrase; choose another"));
	}
	seal(home, &keys, new)
}

/* Replaces a file's bytes with noise of the same length. */
fn scramble(path: &Path) -> io::Result<()> {
	let len = fs::metadata(path)?.len() as usize;
	let mut noise = vec![0u8; len.min(MAX_BACKUP)];
	getrandom::fill(&mut noise).map_err(io::Error::other)?;
	let mut file = fs::OpenOptions::new().write(true).open(path)?;
	file.write_all(&noise)?;
	file.sync_all()
}

/* Overwrites a file with noise before removing it. A missing file is fine. */
fn shred(path: &Path) -> io::Result<()> {
	match scramble(path) {
		Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
		other => other?,
	}
	fs::remove_file(path)
}

fn remove(path: &Path) -> io::Result<()> {
	let gone = match fs::symlink_metadata(path)?.is_dir() {
		true => fs::remove_dir_all(path),
		false => fs::remove_file(path),
	};
	match gone {
		Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
		_ => Ok(()),
	}
}

/*
 * Overwrites and removes the key vaults, the duress file and the access list, and
 * nothing else. It takes milliseconds, so it can run before a reply that must not
 * be slower than usual; `wipe` clears the rest later. Keeps going past failures.
 */
pub fn shred_secrets(home: &Home) -> io::Result<()> {
	let secrets = [
		home.onion_vault(),
		home.sign_vault(),
		home.duress_file(),
		home.access_file(),
	];
	let mut first = None;
	for file in &secrets {
		first = first.or(shred(file).err());
	}
	first.map_or(Ok(()), Err)
}

/* every name hermes puts in a home, besides the `.tmp` files `write_private` leaves */
const OWN: [&str; 10] = [
	"onion.vault",
	"sign.vault",
	"sign.pub",
	"duress.vault",
	"access.vault",
	"hostname",
	"settings.json",
	"bundle",
	"bundle.new",
	"run",
];

/* `write_private` makes `x.tmp` for `x.y`, so every stem above may have one */
fn ours(path: &Path) -> bool {
	let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
	OWN.iter().any(|own| {
		let stem = own.split('.').next().unwrap_or(own);
		name == *own || name.strip_suffix(".tmp") == Some(stem)
	})
}

/*
 * Erases what hermes keeps in the home: keys first, then the staged site, settings,
 * logs and tor's state. It keeps going past files it cannot remove and reports the
 * first failure, so a file some program still holds open does not save the keys.
 *
 * Anything hermes did not put there stays. A home that was pointed at a folder with
 * other things in it must not cost the user those.
 *
 * The overwrite is best effort. On an SSD the old blocks may survive it; what keeps
 * them useless is that the vaults were encrypted to begin with.
 */
pub fn wipe(home: &Home) -> Result<()> {
	let mut first = shred_secrets(home).err();
	for entry in fs::read_dir(home.root())? {
		let gone = entry.and_then(|e| match ours(&e.path()) {
			true => remove(&e.path()),
			false => Ok(()),
		});
		first = first.or(gone.err());
	}
	first.map_or(Ok(()), |e| Err(e.into()))
}

pub fn backup(home: &Home) -> Result<Vec<u8>> {
	let backup = Backup {
		hostname: home.hostname()?,
		signer: home.signer()?,
		onion: fs::read(home.onion_vault())?,
		sign: fs::read(home.sign_vault())?,
	};
	let body = postcard::to_allocvec(&backup)
		.map_err(|e| Error::bad(format!("cannot encode backup: {e}")))?;
	Ok([&BACKUP_MAGIC[..], &body].concat())
}

/* Nothing is written unless the passphrase opens both keys and they match the backup. */
pub fn restore(home: &Home, blob: &[u8], pass: &str) -> Result<Keys> {
	must_be_empty(home)?;
	if blob.len() > MAX_BACKUP || !blob.starts_with(BACKUP_MAGIC) {
		return Err(Error::NotBackup);
	}
	let backup: Backup =
		postcard::from_bytes(&blob[BACKUP_MAGIC.len()..]).map_err(|_| Error::NotBackup)?;
	let keys = Keys {
		onion: open_onion(&backup.onion, pass, &backup.hostname)?,
		signer: open_sign(&backup.sign, pass, &backup.signer)?,
	};
	home::write_private(&home.sign_vault(), &backup.sign)?;
	home::write_private(&home.onion_vault(), &backup.onion)?;
	home.set_hostname(&backup.hostname)?;
	home.set_signer(&backup.signer)?;
	duress::disarm(home)?;
	Ok(keys)
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::Ordering::Relaxed;

	use super::*;

	const PASS: &str = "hunter2-hunter2";

	fn fresh(tag: &str) -> (std::path::PathBuf, Home) {
		let dir = home::scratch(tag);
		let home = Home::open(&dir).unwrap();
		(dir, home)
	}

	fn made(home: &Home) -> Keys {
		let prefix = Prefix::parse("").unwrap();
		create(home, &prefix, 1, PASS, &Progress::default())
			.unwrap()
			.unwrap()
	}

	#[test]
	fn create_then_unlock() {
		let (dir, home) = fresh("keyring");
		let keys = made(&home);
		assert!(has_keys(&home));
		let again = unlock(&home, PASS).unwrap();
		assert_eq!(again.onion.address(), keys.onion.address());
		assert_eq!(again.signer.to_bytes(), keys.signer.to_bytes());
		assert!(matches!(unlock(&home, "wrong-wrong"), Err(Error::Auth)));
		let prefix = Prefix::parse("").unwrap();
		assert!(create(&home, &prefix, 1, PASS, &Progress::default()).is_err());
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn short_pass_and_cancel_write_nothing() {
		let (dir, home) = fresh("keyring");
		let prefix = Prefix::parse("").unwrap();
		assert!(create(&home, &prefix, 1, "short", &Progress::default()).is_err());
		let progress = Progress::default();
		progress.stop.store(true, Relaxed);
		let hard = Prefix::parse("zzzzzzzz").unwrap();
		assert!(create(&home, &hard, 1, PASS, &progress).unwrap().is_none());
		assert!(!has_keys(&home));
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn rekey_swaps_the_passphrase() {
		let (dir, home) = fresh("keyring");
		let keys = made(&home);
		assert!(rekey(&home, "wrong-wrong", "new-pass-phrase").is_err());
		assert!(rekey(&home, PASS, "short").is_err());
		rekey(&home, PASS, "new-pass-phrase").unwrap();
		assert!(matches!(unlock(&home, PASS), Err(Error::Auth)));
		let again = unlock(&home, "new-pass-phrase").unwrap();
		assert_eq!(again.onion.address(), keys.onion.address());
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn backup_restores_into_an_empty_home() {
		let (dir, home) = fresh("keyring");
		let keys = made(&home);
		let blob = backup(&home).unwrap();
		assert!(restore(&home, &blob, PASS).is_err());

		let (dir2, home2) = fresh("keyring");
		assert!(matches!(
			restore(&home2, &blob, "wrong-wrong"),
			Err(Error::Auth)
		));
		assert!(restore(&home2, &blob[..blob.len() - 1], PASS).is_err());
		assert!(restore(&home2, b"junk", PASS).is_err());
		assert!(!has_keys(&home2));
		let back = restore(&home2, &blob, PASS).unwrap();
		assert_eq!(back.onion.address(), keys.onion.address());
		assert_eq!(home2.hostname().unwrap(), home.hostname().unwrap());
		assert_eq!(home2.signer().unwrap(), home.signer().unwrap());
		fs::remove_dir_all(dir).unwrap();
		fs::remove_dir_all(dir2).unwrap();
	}

	#[test]
	fn backup_with_swapped_vault_is_refused() {
		let (dir, home) = fresh("keyring");
		made(&home);
		let (dir2, other) = fresh("keyring");
		made(&other);
		fs::copy(other.onion_vault(), home.onion_vault()).unwrap();
		let blob = backup(&home).unwrap();
		let (dir3, target) = fresh("keyring");
		assert!(restore(&target, &blob, PASS).is_err());
		assert!(!has_keys(&target));
		for d in [dir, dir2, dir3] {
			fs::remove_dir_all(d).unwrap();
		}
	}

	#[test]
	fn wipe_leaves_an_empty_home() {
		let (dir, home) = fresh("keyring");
		made(&home);
		duress::set(&home, PASS, "burn-it-all").unwrap();
		fs::create_dir_all(home.bundle().join("files/img")).unwrap();
		fs::create_dir_all(home.run().join("tor")).unwrap();
		fs::write(home.bundle().join("files/img/a.png"), "x").unwrap();
		fs::write(home.run().join("tor.log"), "x").unwrap();
		fs::write(home.settings_file(), "{}").unwrap();

		fs::write(home.bundle().with_extension("new"), "x").unwrap();
		fs::write(dir.join("settings.tmp"), "x").unwrap();

		wipe(&home).unwrap();
		assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
		assert!(!has_keys(&home));
		assert!(!duress::matches(&home, "burn-it-all"));
		wipe(&home).unwrap();
		made(&home);
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn wipe_spares_what_is_not_ours() {
		let (dir, home) = fresh("keyring");
		made(&home);
		fs::create_dir_all(dir.join("tor")).unwrap();
		fs::write(dir.join("tor/tor.exe"), "program").unwrap();
		fs::write(dir.join("notes.txt"), "mine").unwrap();
		/* names that merely start like hermes's own are the user's */
		fs::write(dir.join("run.sh"), "mine").unwrap();
		fs::write(dir.join("access.log"), "mine").unwrap();
		wipe(&home).unwrap();
		let mut left: Vec<_> = fs::read_dir(&dir)
			.unwrap()
			.map(|e| e.unwrap().file_name())
			.collect();
		left.sort();
		assert_eq!(left, ["access.log", "notes.txt", "run.sh", "tor"]);
		assert!(dir.join("tor/tor.exe").exists());
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn shred_overwrites_before_removing() {
		let (dir, _) = fresh("keyring");
		let file = dir.join("secret");
		fs::write(&file, b"top secret key material").unwrap();
		scramble(&file).unwrap();
		let left = fs::read(&file).unwrap();
		assert_eq!(left.len(), 23);
		assert_ne!(left, b"top secret key material");
		shred(&file).unwrap();
		assert!(!file.exists());
		shred(&file).unwrap();
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn rekey_refuses_the_duress_passphrase() {
		let (dir, home) = fresh("keyring");
		made(&home);
		duress::set(&home, PASS, "burn-it-all").unwrap();
		assert!(rekey(&home, PASS, "burn-it-all").is_err());
		unlock(&home, PASS).unwrap();
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn adopt_keeps_the_tor_address() {
		let (dir, home) = fresh("keyring");
		let tor_dir = home::scratch("tor-hs");
		let key = Key::generate().unwrap();
		key.export_tor(&tor_dir).unwrap();
		let keys = adopt(&home, &tor_dir, PASS).unwrap();
		assert_eq!(keys.onion.address(), key.address());
		assert_eq!(unlock(&home, PASS).unwrap().onion.address(), key.address());
		assert!(adopt(&home, &tor_dir, PASS).is_err());
		fs::remove_dir_all(dir).unwrap();
		fs::remove_dir_all(tor_dir).unwrap();
	}
}
