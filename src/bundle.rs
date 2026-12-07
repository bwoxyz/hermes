use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, onion};

pub const MAX_MANIFEST: usize = 8 << 20;
const MAGIC: &[u8; 8] = b"HERMESB1";
const CONTEXT: &[u8] = b"hermes bundle v1\0";
const HEAD: usize = 8 + 32 + 64;
const MAX_PATH: usize = 512;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Entry {
	pub path: String,
	pub size: u64,
	pub hash: [u8; 32],
}

/*
 * `seq` only ever grows, so a mirror can refuse to roll a site back. There is no
 * timestamp on purpose: build times would leak the author's working hours.
 */
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Manifest {
	pub seq: u64,
	pub origin: String,
	pub files: Vec<Entry>,
}

impl Manifest {
	pub fn check(&self) -> Result<()> {
		onion::parse(&self.origin)?;
		for e in &self.files {
			check_path(&e.path)?;
		}
		if !self.files.windows(2).all(|w| w[0].path < w[1].path) {
			return Err(Error::bad("manifest paths are not sorted and unique"));
		}
		Ok(())
	}
}

pub fn check_path(path: &str) -> Result<()> {
	let bad = |why: &str| Error::bad(format!("unsafe path {path:?}: {why}"));
	if path.is_empty() || path.len() > MAX_PATH {
		return Err(bad("empty or too long"));
	}
	if path
		.chars()
		.any(|c| c.is_control() || c == '\\' || c == ':')
	{
		return Err(bad("control character, backslash or colon"));
	}
	for part in path.split('/') {
		if part.is_empty() || part.starts_with('.') {
			return Err(bad("empty, hidden or relative component"));
		}
	}
	Ok(())
}

pub fn sign(manifest: &Manifest, key: &SigningKey) -> Result<Vec<u8>> {
	manifest.check()?;
	let body = postcard::to_allocvec(manifest)
		.map_err(|e| Error::bad(format!("cannot encode manifest: {e}")))?;
	let sig = key.sign(&[CONTEXT, &body].concat());
	let mut blob = Vec::with_capacity(HEAD + body.len());
	blob.extend_from_slice(MAGIC);
	blob.extend_from_slice(key.verifying_key().as_bytes());
	blob.extend_from_slice(&sig.to_bytes());
	blob.extend_from_slice(&body);
	Ok(blob)
}

/* Checks the signature against the key embedded in the blob and returns that key. */
pub fn open(blob: &[u8]) -> Result<(Manifest, [u8; 32])> {
	if blob.len() < HEAD || blob.len() > MAX_MANIFEST || &blob[..8] != MAGIC {
		return Err(Error::bad("not a hermes manifest"));
	}
	let signer: [u8; 32] = blob[8..40].try_into().unwrap();
	let sig = Signature::from_bytes(blob[40..HEAD].try_into().unwrap());
	let body = &blob[HEAD..];
	VerifyingKey::from_bytes(&signer)
		.and_then(|vk| vk.verify_strict(&[CONTEXT, body].concat(), &sig))
		.map_err(|_| Error::Sig)?;
	let (manifest, rest) = postcard::take_from_bytes::<Manifest>(body)
		.map_err(|e| Error::bad(format!("cannot decode manifest: {e}")))?;
	if !rest.is_empty() {
		return Err(Error::bad("trailing bytes after manifest"));
	}
	manifest.check()?;
	Ok((manifest, signer))
}

pub fn verify(blob: &[u8], signer: &[u8; 32]) -> Result<Manifest> {
	let (manifest, embedded) = open(blob)?;
	if &embedded != signer {
		return Err(Error::Sig);
	}
	Ok(manifest)
}

#[cfg(test)]
mod tests {
	use super::*;

	const ORIGIN: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

	fn entry(path: &str) -> Entry {
		Entry {
			path: path.into(),
			size: 3,
			hash: [9; 32],
		}
	}

	fn manifest(paths: &[&str]) -> Manifest {
		Manifest {
			seq: 1,
			origin: ORIGIN.into(),
			files: paths.iter().map(|p| entry(p)).collect(),
		}
	}

	fn key(seed: u8) -> SigningKey {
		SigningKey::from_bytes(&[seed; 32])
	}

	#[test]
	fn roundtrip() {
		let m = manifest(&["css/site.css", "index.html"]);
		let blob = sign(&m, &key(1)).unwrap();
		let pinned = key(1).verifying_key().to_bytes();
		assert_eq!(verify(&blob, &pinned).unwrap(), m);
	}

	#[test]
	fn wrong_signer_rejected() {
		let blob = sign(&manifest(&["index.html"]), &key(1)).unwrap();
		let other = key(2).verifying_key().to_bytes();
		assert!(matches!(verify(&blob, &other), Err(Error::Sig)));
	}

	#[test]
	fn any_flipped_bit_fails() {
		let blob = sign(&manifest(&["index.html"]), &key(1)).unwrap();
		let pinned = key(1).verifying_key().to_bytes();
		for i in 0..blob.len() {
			let mut bad = blob.clone();
			bad[i] ^= 1;
			assert!(verify(&bad, &pinned).is_err(), "byte {i}");
		}
	}

	#[test]
	fn refuses_to_sign_bad_manifests() {
		assert!(sign(&manifest(&["b", "a"]), &key(1)).is_err());
		assert!(sign(&manifest(&["a", "a"]), &key(1)).is_err());
		let mut m = manifest(&["a"]);
		m.origin = "example.com".into();
		assert!(sign(&m, &key(1)).is_err());
	}

	#[test]
	fn path_rules() {
		for good in ["index.html", "a/b/c.png", "日本語/ページ.html", "a b.txt"] {
			check_path(good).unwrap();
		}
		let long = "a".repeat(MAX_PATH + 1);
		let bad = [
			"",
			"/etc/passwd",
			"../x",
			"a/../b",
			"a//b",
			"a/",
			".git/config",
			"a/.env",
			"a\\b",
			"c:x",
			"a\0b",
			"a\nb",
			&long,
		];
		for path in bad {
			assert!(check_path(path).is_err(), "{path:?}");
		}
	}
}
