use std::{fs, io::ErrorKind};

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
	Error, Result, enc,
	home::{self, Home},
	vault::{self, Cost},
};

/*
 * Who may open the site. Two locks, usable alone or together.
 *
 * An invite is Tor client authorization (rend-spec-v3, client authorization): tor
 * encrypts the service descriptor to each invited x25519 key, so a visitor without
 * one cannot even find out where the service is. Hermes hands the private half to
 * the user once and keeps only the public half.
 *
 * The phrase is one shared word that the web server asks for (see gate.rs). Weaker:
 * anyone who has the address reaches the server and can try phrases.
 *
 * The names and the phrase say who a site is for. They are sealed under a key derived
 * from the signing key, so they can be read only while the home is unlocked. Every
 * home holds this file, padded to one size: the disk does not show whether a site is
 * restricted or how many people were invited.
 */

pub const MAX_INVITES: usize = 16;
pub const MIN_PHRASE: usize = 8;
pub const MAX_PHRASE: usize = 128;
pub const MAX_NAME: usize = 32;

const CONTEXT: &str = "hermes access v1 sealing key";
const PADDED: usize = 4096;

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Invite {
	pub name: String,
	pub public: [u8; 32],
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct Access {
	pub invites: Vec<Invite>,
	pub phrase: Option<String>,
}

impl Drop for Access {
	fn drop(&mut self) {
		self.phrase.zeroize();
	}
}

impl Access {
	/* What tor needs to know about the invited: their public keys. */
	pub fn clients(&self) -> Vec<[u8; 32]> {
		self.invites.iter().map(|i| i.public).collect()
	}
}

fn key(signer: &SigningKey) -> Zeroizing<[u8; 32]> {
	Zeroizing::new(blake3::derive_key(CONTEXT, signer.as_bytes()))
}

pub fn load(home: &Home, signer: &SigningKey) -> Result<Access> {
	let sealed = match fs::read(home.access_file()) {
		Ok(sealed) => sealed,
		Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Access::default()),
		Err(e) => return Err(e.into()),
	};
	let damaged = || Error::bad("the access list is damaged or belongs to other keys");
	let plain = vault::open("access", key(signer).as_slice(), &sealed).map_err(|_| damaged())?;
	let (access, _padding) = postcard::take_from_bytes(&plain).map_err(|_| damaged())?;
	Ok(access)
}

pub fn save(home: &Home, signer: &SigningKey, access: &Access) -> Result<()> {
	let mut plain = Zeroizing::new(
		postcard::to_allocvec(access).map_err(|e| Error::bad(format!("cannot encode: {e}")))?,
	);
	if plain.len() > PADDED {
		return Err(Error::bad("the access list is too long"));
	}
	plain.resize(PADDED, 0);
	let sealed = vault::seal("access", key(signer).as_slice(), &plain, Cost::KEYED)?;
	Ok(home::write_private(&home.access_file(), &sealed)?)
}

/* RFC 7748 §5: clamping the scalar here means every implementation reads it the same. */
fn keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
	let mut secret = Zeroizing::new([0u8; 32]);
	getrandom::fill(secret.as_mut_slice())
		.map_err(|e| Error::bad(format!("system random source failed: {e}")))?;
	secret[0] &= 248;
	secret[31] &= 127;
	secret[31] |= 64;
	let public = public_of(&secret);
	Ok((secret, public))
}

fn public_of(secret: &[u8; 32]) -> [u8; 32] {
	MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/* The form Tor Browser asks for and `ClientAuthV3` takes: base32, no padding. */
pub fn encode(key: &[u8; 32]) -> String {
	enc::b32(key).to_ascii_uppercase()
}

pub fn clean_name(name: &str) -> Result<String> {
	let name = name.trim();
	let count = name.chars().count();
	if count == 0 || count > MAX_NAME || name.chars().any(char::is_control) {
		return Err(Error::bad(format!(
			"an invite needs a name of 1 to {MAX_NAME} characters"
		)));
	}
	Ok(name.to_string())
}

/*
 * Adds an invite and returns its private key. This is the only moment the key
 * exists here: it is not stored, so a lost one is replaced, not recovered.
 */
pub fn invite(home: &Home, signer: &SigningKey, name: &str) -> Result<Zeroizing<String>> {
	let name = clean_name(name)?;
	let mut access = load(home, signer)?;
	if access.invites.iter().any(|i| i.name == name) {
		return Err(Error::InviteTaken(name));
	}
	if access.invites.len() >= MAX_INVITES {
		return Err(Error::InviteLimit);
	}
	let (secret, public) = keypair()?;
	access.invites.push(Invite { name, public });
	save(home, signer, &access)?;
	Ok(Zeroizing::new(encode(&secret)))
}

/* True if there was such an invite. It keeps working until the site is published again. */
pub fn revoke(home: &Home, signer: &SigningKey, name: &str) -> Result<bool> {
	let mut access = load(home, signer)?;
	let before = access.invites.len();
	access.invites.retain(|i| i.name != name.trim());
	let found = access.invites.len() < before;
	if found {
		save(home, signer, &access)?;
	}
	Ok(found)
}

pub fn clean_phrase(phrase: &str) -> Result<String> {
	let phrase = phrase.trim();
	let count = phrase.chars().count();
	if !(MIN_PHRASE..=MAX_PHRASE).contains(&count) || phrase.chars().any(char::is_control) {
		return Err(Error::bad(format!(
			"the phrase needs {MIN_PHRASE} to {MAX_PHRASE} characters"
		)));
	}
	Ok(phrase.to_string())
}

/* `None` removes the phrase. */
pub fn set_phrase(home: &Home, signer: &SigningKey, phrase: Option<&str>) -> Result<()> {
	let mut access = load(home, signer)?;
	access.phrase.zeroize();
	access.phrase = phrase.map(clean_phrase).transpose()?;
	save(home, signer, &access)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn fresh(tag: &str) -> (std::path::PathBuf, Home, SigningKey) {
		let dir = home::scratch(tag);
		let home = Home::open(&dir).unwrap();
		(dir, home, SigningKey::from_bytes(&[7u8; 32]))
	}

	/* RFC 7748 §6.1 */
	#[test]
	fn x25519_public_key_vector() {
		let unhex = |s: &str| <[u8; 32]>::try_from(enc::unhex(s).unwrap()).unwrap();
		let alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
		let want = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
		assert_eq!(public_of(&alice), want);
	}

	#[test]
	fn invite_returns_the_private_half_once() {
		let (dir, home, signer) = fresh("access");
		let secret = invite(&home, &signer, "  alice ").unwrap();
		assert_eq!(secret.len(), 52);
		assert!(
			secret
				.bytes()
				.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
		);
		let raw = enc::b32_decode(&secret.to_ascii_lowercase()).unwrap();
		let access = load(&home, &signer).unwrap();
		assert_eq!(access.invites.len(), 1);
		assert_eq!(access.invites[0].name, "alice");
		assert_eq!(
			access.invites[0].public,
			public_of(&raw.try_into().unwrap())
		);
		let on_disk = fs::read(home.access_file()).unwrap();
		assert!(!on_disk.windows(5).any(|w| w == b"alice"));
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn names_are_unique_and_limited() {
		let (dir, home, signer) = fresh("access");
		invite(&home, &signer, "bob").unwrap();
		assert!(invite(&home, &signer, "bob").is_err());
		assert!(invite(&home, &signer, " ").is_err());
		assert!(invite(&home, &signer, &"x".repeat(MAX_NAME + 1)).is_err());
		for n in 1..MAX_INVITES {
			invite(&home, &signer, &format!("friend {n}")).unwrap();
		}
		assert!(invite(&home, &signer, "one too many").is_err());
		assert!(revoke(&home, &signer, "bob").unwrap());
		assert!(!revoke(&home, &signer, "bob").unwrap());
		assert_eq!(
			load(&home, &signer).unwrap().clients().len(),
			MAX_INVITES - 1
		);
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn phrase_is_set_and_cleared() {
		let (dir, home, signer) = fresh("access");
		assert!(set_phrase(&home, &signer, Some("short")).is_err());
		set_phrase(&home, &signer, Some(" 合言葉は山と川です ")).unwrap();
		let phrase = load(&home, &signer).unwrap().phrase.clone();
		assert_eq!(phrase.as_deref(), Some("合言葉は山と川です"));
		set_phrase(&home, &signer, None).unwrap();
		assert!(load(&home, &signer).unwrap().phrase.is_none());
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn file_size_says_nothing() {
		let (dir, home, signer) = fresh("access");
		save(&home, &signer, &Access::default()).unwrap();
		let empty = fs::metadata(home.access_file()).unwrap().len();
		for n in 0..MAX_INVITES {
			invite(&home, &signer, &format!("{n}{}", "名".repeat(MAX_NAME - 2))).unwrap();
		}
		set_phrase(&home, &signer, Some(&"語".repeat(MAX_PHRASE))).unwrap();
		assert_eq!(fs::metadata(home.access_file()).unwrap().len(), empty);
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn other_keys_cannot_read_it() {
		let (dir, home, signer) = fresh("access");
		invite(&home, &signer, "carol").unwrap();
		let other = SigningKey::from_bytes(&[8u8; 32]);
		assert!(load(&home, &other).is_err());
		assert!(load(&Home::open(&dir.join("empty")).unwrap(), &other).is_ok());
		fs::remove_dir_all(dir).unwrap();
	}
}
