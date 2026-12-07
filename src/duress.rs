use std::fs;

use zeroize::Zeroizing;

use crate::{
	Error, Result,
	home::{self, Home},
	keyring,
	vault::{self, Cost},
};

/*
 * A second passphrase that erases everything when it is typed at the lock.
 *
 * It is stored as a sealed empty vault, so checking it costs an attacker the same
 * slow key derivation as the real one. A home that has no duress passphrase holds the
 * same kind of file, sealed under random bytes nobody knows: looking at the disk does
 * not show whether one is set.
 */

pub const MIN_LEN: usize = 6;

fn store(home: &Home, pass: &[u8]) -> Result<()> {
	let sealed = vault::seal("duress", pass, b"", Cost::DEFAULT)?;
	Ok(home::write_private(&home.duress_file(), &sealed)?)
}

/* Leaves the home with a passphrase that cannot be typed. */
pub fn disarm(home: &Home) -> Result<()> {
	let mut noise = Zeroizing::new([0u8; 32]);
	getrandom::fill(noise.as_mut_slice())
		.map_err(|e| Error::bad(format!("system random source failed: {e}")))?;
	store(home, noise.as_slice())
}

/* `pass` is the real passphrase, asked again so an unattended window cannot arm this. */
pub fn set(home: &Home, pass: &str, duress: &str) -> Result<()> {
	keyring::unlock(home, pass)?;
	if duress.chars().count() < MIN_LEN {
		return Err(Error::DuressShort);
	}
	if duress == pass {
		return Err(Error::DuressSame);
	}
	store(home, duress.as_bytes())
}

pub fn clear(home: &Home, pass: &str) -> Result<()> {
	keyring::unlock(home, pass)?;
	disarm(home)
}

pub fn matches(home: &Home, pass: &str) -> bool {
	let Ok(sealed) = fs::read(home.duress_file()) else {
		return false;
	};
	vault::open("duress", pass.as_bytes(), &sealed).is_ok()
}

/*
 * For every front end, after any step that opened the keys with `pass`: if the step
 * failed on the passphrase and `pass` is the duress one, the key files are shredded
 * and this returns true. The caller then reports the step's own `Auth` error, so the
 * answer reads like any wrong guess, and clears the rest of the home with
 * `keyring::wipe` when it can. Errors while shredding are not reported: a different
 * message would say what just happened.
 *
 * Both a wrong guess and the duress passphrase cost the step's key derivation plus
 * the one here; only the shredding, a few milliseconds, comes on top.
 */
pub fn tripped<T>(home: &Home, pass: &str, out: &Result<T>) -> bool {
	if !matches!(out, Err(Error::Auth)) || !matches(home, pass) {
		return false;
	}
	let _ = keyring::shred_secrets(home);
	true
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::vanity::{Prefix, Progress};

	const PASS: &str = "hunter2-hunter2";

	fn made() -> (std::path::PathBuf, Home) {
		let dir = home::scratch("duress");
		let home = Home::open(&dir).unwrap();
		let prefix = Prefix::parse("").unwrap();
		keyring::create(&home, &prefix, 1, PASS, &Progress::default())
			.unwrap()
			.unwrap();
		(dir, home)
	}

	#[test]
	fn set_match_clear() {
		let (dir, home) = made();
		assert!(!matches(&home, "burn-it-all"));
		assert!(!matches(&home, PASS));
		assert!(!matches(&home, ""));
		set(&home, PASS, "burn-it-all").unwrap();
		assert!(matches(&home, "burn-it-all"));
		assert!(!matches(&home, "burn-it-al"));
		assert!(!matches(&home, PASS));
		clear(&home, PASS).unwrap();
		assert!(!matches(&home, "burn-it-all"));
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn set_needs_the_real_passphrase() {
		let (dir, home) = made();
		assert!(matches!(
			set(&home, "wrong-wrong", "burn-it-all"),
			Err(Error::Auth)
		));
		assert!(matches!(clear(&home, "wrong-wrong"), Err(Error::Auth)));
		assert!(set(&home, PASS, PASS).is_err());
		assert!(set(&home, PASS, "short").is_err());
		assert!(!matches(&home, "burn-it-all"));
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn tripped_only_by_the_duress_passphrase() {
		let (dir, home) = made();
		set(&home, PASS, "burn-it-all").unwrap();
		for wrong in ["wrong-wrong", PASS] {
			let out = keyring::unlock(&home, wrong).map(drop);
			assert!(!tripped(&home, wrong, &out), "{wrong}");
		}
		assert!(keyring::has_keys(&home));
		/* any step that fails on the passphrase counts, not only unlock */
		let out = keyring::rekey(&home, "burn-it-all", "x");
		assert!(matches!(out, Err(Error::Auth)));
		assert!(tripped(&home, "burn-it-all", &out));
		assert!(!keyring::has_keys(&home));
		assert!(!home.duress_file().exists() && !home.access_file().exists());
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn armed_and_unarmed_look_alike() {
		let (dir, home) = made();
		let unarmed = fs::metadata(home.duress_file()).unwrap().len();
		set(&home, PASS, "burn-it-all").unwrap();
		assert_eq!(fs::metadata(home.duress_file()).unwrap().len(), unarmed);
		set(&home, PASS, "a much longer duress passphrase than before").unwrap();
		assert_eq!(fs::metadata(home.duress_file()).unwrap().len(), unarmed);
		fs::remove_dir_all(dir).unwrap();
	}
}
