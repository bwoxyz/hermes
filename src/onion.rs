use std::path::Path;

use curve25519_dalek::{
	edwards::{CompressedEdwardsY, EdwardsPoint},
	scalar::Scalar,
};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::{Error, Result, enc, home};

const VERSION: u8 = 3;
const SUFFIX: &str = ".onion";
const SECRET_TAG: &[u8; 32] = b"== ed25519v1-secret: type0 ==\0\0\0";
const PUBLIC_TAG: &[u8; 32] = b"== ed25519v1-public: type0 ==\0\0\0";

/* An expanded ed25519 key as Tor stores it: clamped scalar, then the nonce prefix. */
#[derive(Clone)]
pub struct Key {
	secret: Zeroizing<[u8; 64]>,
	public: [u8; 32],
}

impl Key {
	pub fn generate() -> Result<Key> {
		let mut secret = Zeroizing::new([0u8; 64]);
		getrandom::fill(secret.as_mut_slice())
			.map_err(|e| Error::bad(format!("system random source failed: {e}")))?;
		secret[0] &= 248;
		secret[31] &= 63;
		secret[31] |= 64;
		Key::from_secret(&secret)
	}

	pub fn from_secret(secret: &[u8; 64]) -> Result<Key> {
		if secret[0] & 7 != 0 || secret[31] & 0xC0 != 0x40 {
			return Err(Error::bad("onion key scalar is not clamped"));
		}
		let mut a = Zeroizing::new([0u8; 32]);
		a.copy_from_slice(&secret[..32]);
		let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*a));
		let public = EdwardsPoint::mul_base(&scalar).compress().to_bytes();
		Ok(Key {
			secret: Zeroizing::new(*secret),
			public,
		})
	}

	pub fn secret(&self) -> &[u8; 64] {
		&self.secret
	}

	pub fn public(&self) -> &[u8; 32] {
		&self.public
	}

	pub fn address(&self) -> String {
		address(&self.public)
	}

	/* Reads the key of an existing onion service from its HiddenServiceDir. */
	pub fn import_tor(dir: &Path) -> Result<Key> {
		let file = dir.join("hs_ed25519_secret_key");
		let bad = || Error::NotTorKey;
		if std::fs::metadata(&file).map_err(|_| bad())?.len() != 96 {
			return Err(bad());
		}
		let raw = Zeroizing::new(std::fs::read(&file)?);
		if raw.len() != 96 || &raw[..32] != SECRET_TAG {
			return Err(bad());
		}
		let mut secret = Zeroizing::new([0u8; 64]);
		secret.copy_from_slice(&raw[32..]);
		Key::from_secret(&secret)
	}

	/* Writes the key unencrypted, in the layout of a Tor HiddenServiceDir. */
	pub fn export_tor(&self, dir: &Path) -> Result<()> {
		home::mkdir_private(dir)?;
		let mut secret = Zeroizing::new([0u8; 96]);
		secret[..32].copy_from_slice(SECRET_TAG);
		secret[32..].copy_from_slice(self.secret.as_slice());
		let mut public = [0u8; 64];
		public[..32].copy_from_slice(PUBLIC_TAG);
		public[32..].copy_from_slice(&self.public);
		home::write_private(&dir.join("hs_ed25519_secret_key"), secret.as_slice())?;
		home::write_private(&dir.join("hs_ed25519_public_key"), &public)?;
		home::write_private(
			&dir.join("hostname"),
			format!("{}\n", self.address()).as_bytes(),
		)?;
		Ok(())
	}
}

fn checksum(public: &[u8; 32]) -> [u8; 2] {
	/* rend-spec-v3 §6: H(".onion checksum" | PUBKEY | VERSION)[:2] */
	let mut h = Sha3_256::new();
	h.update(b".onion checksum");
	h.update(public);
	h.update([VERSION]);
	let sum = h.finalize();
	[sum[0], sum[1]]
}

pub fn address(public: &[u8; 32]) -> String {
	let mut raw = [0u8; 35];
	raw[..32].copy_from_slice(public);
	raw[32..34].copy_from_slice(&checksum(public));
	raw[34] = VERSION;
	enc::b32(&raw) + SUFFIX
}

pub fn parse(addr: &str) -> Result<[u8; 32]> {
	let bad = || Error::bad(format!("not a v3 onion address: {addr}"));
	let label = addr.strip_suffix(SUFFIX).ok_or_else(bad)?;
	if label.len() != 56 {
		return Err(bad());
	}
	let raw = enc::b32_decode(label).ok_or_else(bad)?;
	let public: [u8; 32] = raw[..32].try_into().map_err(|_| bad())?;
	if raw[34] != VERSION || raw[32..34] != checksum(&public) {
		return Err(bad());
	}
	/* Tor refuses keys with a small-order component; so do we */
	let point = CompressedEdwardsY(public).decompress().ok_or_else(bad)?;
	if !point.is_torsion_free() {
		return Err(bad());
	}
	Ok(public)
}

#[cfg(test)]
pub(crate) mod tests {
	use ed25519_dalek::{
		Sha512, Signature, VerifyingKey,
		hazmat::{ExpandedSecretKey, raw_sign},
	};

	use super::*;

	pub(crate) fn sign_roundtrip(key: &Key) {
		let esk = ExpandedSecretKey::from_bytes(key.secret());
		let vk = VerifyingKey::from_bytes(key.public()).unwrap();
		let sig: Signature = raw_sign::<Sha512>(&esk, b"hermes", &vk);
		vk.verify_strict(b"hermes", &sig).unwrap();
	}

	#[test]
	fn known_addresses_parse() {
		let known = [
			"duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
			"2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
		];
		for addr in known {
			let public = parse(addr).unwrap();
			assert_eq!(address(&public), addr);
		}
	}

	#[test]
	fn rejects_bad_addresses() {
		let good = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
		assert!(parse(&good.replace("duck", "dock")).is_err());
		assert!(parse(&good.to_uppercase()).is_err());
		assert!(parse(good.trim_end_matches(".onion")).is_err());
		assert!(parse("short.onion").is_err());
		assert!(parse(&address(&[0u8; 32])).is_err());
	}

	#[test]
	fn generated_key_signs() {
		let key = Key::generate().unwrap();
		assert_eq!(parse(&key.address()).unwrap(), *key.public());
		sign_roundtrip(&key);
	}

	#[test]
	fn unclamped_secret_rejected() {
		let key = Key::generate().unwrap();
		let mut secret = *key.secret();
		secret[0] |= 1;
		assert!(Key::from_secret(&secret).is_err());
	}

	#[test]
	fn tor_layout() {
		let dir = home::scratch("onion");
		let key = Key::generate().unwrap();
		key.export_tor(&dir).unwrap();
		let secret = std::fs::read(dir.join("hs_ed25519_secret_key")).unwrap();
		assert_eq!(secret.len(), 96);
		assert_eq!(&secret[32..], key.secret());
		assert_eq!(
			std::fs::read(dir.join("hs_ed25519_public_key"))
				.unwrap()
				.len(),
			64
		);
		assert_eq!(Key::import_tor(&dir).unwrap().secret(), key.secret());
		std::fs::write(dir.join("hs_ed25519_secret_key"), [0u8; 96]).unwrap();
		assert!(Key::import_tor(&dir).is_err());
		assert!(Key::import_tor(&dir.join("missing")).is_err());
		std::fs::remove_dir_all(dir).unwrap();
	}
}
