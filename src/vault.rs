use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
	Key, XChaCha20Poly1305, XNonce,
	aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::{Error, Result};

const MAGIC: &[u8; 8] = b"HERMESV1";
const SALT: usize = 16;
const NONCE: usize = 24;
const HEAD: usize = 8 + 12 + SALT;
const TAG: usize = 16;

/* a hostile file must not be able to make us allocate without bound */
const MAX_MEM_KIB: u32 = 1 << 20;
const MAX_PASSES: u32 = 16;
const MAX_LANES: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cost {
	pub mem_kib: u32,
	pub passes: u32,
	pub lanes: u32,
}

impl Cost {
	/* RFC 9106 §4, second recommended option, single lane */
	pub const DEFAULT: Cost = Cost {
		mem_kib: 64 * 1024,
		passes: 3,
		lanes: 1,
	};

	/*
	 * For sealing under bytes that already are a random key. Slowing a guesser down
	 * is pointless there: no one can guess 256 random bits at any speed.
	 */
	pub const KEYED: Cost = Cost {
		mem_kib: 8,
		passes: 1,
		lanes: 1,
	};
}

pub fn seal(kind: &str, pass: &[u8], plain: &[u8], cost: Cost) -> Result<Vec<u8>> {
	let mut blob = Vec::with_capacity(HEAD + NONCE + plain.len() + TAG);
	blob.extend_from_slice(MAGIC);
	for v in [cost.mem_kib, cost.passes, cost.lanes] {
		blob.extend_from_slice(&v.to_le_bytes());
	}
	let mut fresh = [0u8; SALT + NONCE];
	getrandom::fill(&mut fresh)
		.map_err(|e| Error::bad(format!("system random source failed: {e}")))?;
	blob.extend_from_slice(&fresh);

	let key = derive(pass, &blob[8 + 12..HEAD], cost)?;
	let aad = aad(&blob[..HEAD], kind);
	let boxed = XChaCha20Poly1305::new(Key::from_slice(key.as_slice()))
		.encrypt(
			XNonce::from_slice(&blob[HEAD..]),
			Payload {
				msg: plain,
				aad: &aad,
			},
		)
		.map_err(|_| Error::bad("encryption failed"))?;
	blob.extend_from_slice(&boxed);
	Ok(blob)
}

pub fn open(kind: &str, pass: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
	if blob.len() < HEAD + NONCE + TAG || &blob[..8] != MAGIC {
		return Err(Error::bad("not a hermes key file"));
	}
	let word = |i: usize| u32::from_le_bytes(blob[8 + 4 * i..12 + 4 * i].try_into().unwrap());
	let cost = Cost {
		mem_kib: word(0),
		passes: word(1),
		lanes: word(2),
	};
	if cost.mem_kib > MAX_MEM_KIB || cost.passes > MAX_PASSES || cost.lanes > MAX_LANES {
		return Err(Error::bad(
			"key file asks for unreasonable key-derivation cost",
		));
	}
	let key = derive(pass, &blob[8 + 12..HEAD], cost)?;
	let aad = aad(&blob[..HEAD], kind);
	let (nonce, boxed) = blob[HEAD..].split_at(NONCE);
	XChaCha20Poly1305::new(Key::from_slice(key.as_slice()))
		.decrypt(
			XNonce::from_slice(nonce),
			Payload {
				msg: boxed,
				aad: &aad,
			},
		)
		.map(Zeroizing::new)
		.map_err(|_| Error::Auth)
}

/* binding the kind stops one vault from being swapped in for another */
fn aad(head: &[u8], kind: &str) -> Vec<u8> {
	[head, kind.as_bytes()].concat()
}

fn derive(pass: &[u8], salt: &[u8], cost: Cost) -> Result<Zeroizing<[u8; 32]>> {
	let params = Params::new(cost.mem_kib, cost.passes, cost.lanes, Some(32))
		.map_err(|e| Error::bad(format!("bad key-derivation cost: {e}")))?;
	let mut key = Zeroizing::new([0u8; 32]);
	Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
		.hash_password_into(pass, salt, key.as_mut_slice())
		.map_err(|e| Error::bad(format!("key derivation failed: {e}")))?;
	Ok(key)
}

#[cfg(test)]
mod tests {
	use super::*;

	const FAST: Cost = Cost {
		mem_kib: 64,
		passes: 1,
		lanes: 1,
	};

	#[test]
	fn roundtrip() {
		let blob = seal("onion", b"pass", b"secret", FAST).unwrap();
		assert_eq!(open("onion", b"pass", &blob).unwrap().as_slice(), b"secret");
	}

	#[test]
	fn salts_differ() {
		let a = seal("onion", b"pass", b"secret", FAST).unwrap();
		let b = seal("onion", b"pass", b"secret", FAST).unwrap();
		assert_ne!(a, b);
	}

	#[test]
	fn wrong_pass_or_kind() {
		let blob = seal("onion", b"pass", b"secret", FAST).unwrap();
		assert!(matches!(open("onion", b"Pass", &blob), Err(Error::Auth)));
		assert!(matches!(open("sign", b"pass", &blob), Err(Error::Auth)));
	}

	#[test]
	fn any_flipped_bit_fails() {
		let blob = seal("onion", b"pass", b"secret", FAST).unwrap();
		for i in 8..blob.len() {
			let mut bad = blob.clone();
			bad[i] ^= 1;
			assert!(open("onion", b"pass", &bad).is_err(), "byte {i}");
		}
	}

	#[test]
	fn hostile_cost_rejected() {
		let mut blob = seal("onion", b"pass", b"secret", FAST).unwrap();
		blob[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
		assert!(matches!(open("onion", b"pass", &blob), Err(Error::Bad(_))));
		assert!(open("onion", b"pass", b"short").is_err());
	}
}
