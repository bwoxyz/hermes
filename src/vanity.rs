use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use curve25519_dalek::{
	edwards::{CompressedEdwardsY, EdwardsPoint},
	scalar::Scalar,
};
use zeroize::Zeroizing;

use crate::{Error, Result, enc, onion::Key};

pub const MAX_PREFIX: usize = 16;
const WALK: u64 = 1 << 32;
const TICK: u64 = 1024;

pub struct Prefix {
	bytes: Vec<u8>,
	mask: Vec<u8>,
	len: usize,
}

impl Prefix {
	pub fn parse(s: &str) -> Result<Prefix> {
		if s.len() > MAX_PREFIX {
			return Err(Error::bad(format!(
				"prefix is longer than {MAX_PREFIX} characters"
			)));
		}
		let n = (5 * s.len()).div_ceil(8);
		let (mut bytes, mut mask) = (vec![0u8; n], vec![0u8; n]);
		for (i, c) in s.bytes().enumerate() {
			let v = enc::b32_val(c)
				.ok_or_else(|| Error::bad("prefix may only use the letters a-z and digits 2-7"))?;
			for j in 0..5 {
				let bit = 5 * i + j;
				mask[bit / 8] |= 0x80 >> (bit % 8);
				bytes[bit / 8] |= ((v >> (4 - j)) & 1) << (7 - bit % 8);
			}
		}
		Ok(Prefix {
			bytes,
			mask,
			len: s.len(),
		})
	}

	pub fn matches(&self, public: &[u8; 32]) -> bool {
		self.bytes
			.iter()
			.zip(&self.mask)
			.zip(public)
			.all(|((b, m), p)| p & m == *b)
	}

	pub fn expected_tries(&self) -> f64 {
		32f64.powi(self.len as i32)
	}
}

#[derive(Default)]
pub struct Progress {
	pub tries: AtomicU64,
	pub stop: AtomicBool,
}

/* Returns None only when `progress.stop` was set from outside. */
pub fn search(prefix: &Prefix, threads: usize, progress: &Progress) -> Result<Option<Key>> {
	std::thread::scope(|s| {
		let run = || {
			let found = worker(prefix, progress);
			progress.stop.store(true, Relaxed);
			found
		};
		let workers: Vec<_> = (0..threads.max(1)).map(|_| s.spawn(run)).collect();
		let mut found = None;
		for w in workers {
			let key = w
				.join()
				.map_err(|_| Error::bad("vanity worker panicked"))??;
			found = found.or(key);
		}
		Ok(found)
	})
}

fn worker(prefix: &Prefix, progress: &Progress) -> Result<Option<Key>> {
	let step = EdwardsPoint::mul_base(&Scalar::from(8u8));
	while !progress.stop.load(Relaxed) {
		let seed = Key::generate()?;
		if let Some(key) = walk(&seed, &step, prefix, progress)? {
			return Ok(Some(key));
		}
	}
	Ok(None)
}

/*
 * Candidate n is the key with scalar a + 8n. Its public point is A + n*(8B), so each
 * candidate costs one point addition instead of a full scalar multiplication. Stepping
 * by 8 keeps the low three bits of the scalar clear, as clamping requires.
 */
fn walk(
	seed: &Key,
	step: &EdwardsPoint,
	prefix: &Prefix,
	progress: &Progress,
) -> Result<Option<Key>> {
	let mut point = CompressedEdwardsY(*seed.public())
		.decompress()
		.ok_or_else(|| Error::bad("generated key is not on the curve"))?;
	for n in 0..WALK {
		if n % TICK == TICK - 1 {
			progress.tries.fetch_add(TICK, Relaxed);
			if progress.stop.load(Relaxed) {
				return Ok(None);
			}
		}
		let public = point.compress().to_bytes();
		if prefix.matches(&public) {
			return advance(seed, n, &public);
		}
		point += step;
	}
	Ok(None)
}

fn advance(seed: &Key, n: u64, public: &[u8; 32]) -> Result<Option<Key>> {
	let mut secret = Zeroizing::new(*seed.secret());
	let mut carry = u128::from(n) * 8;
	for b in secret[..32].iter_mut() {
		carry += u128::from(*b);
		*b = carry as u8;
		carry >>= 8;
	}
	/* the walk ran past 2^255 and broke the clamp; the caller starts a fresh seed */
	if secret[31] & 0xC0 != 0x40 {
		return Ok(None);
	}
	/* recompute the public key the slow way before trusting the incremental result */
	let key = Key::from_secret(&secret)?;
	if key.public() != public {
		return Err(Error::bad(
			"vanity self-check failed: key does not match its address",
		));
	}
	Ok(Some(key))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::onion::{self, tests::sign_roundtrip};

	#[test]
	fn prefix_bits() {
		let p = Prefix::parse("ab").unwrap();
		assert_eq!(p.mask, [0xFF, 0xC0]);
		assert_eq!(p.bytes, [0x00, 0x40]);
		assert!(Prefix::parse("a1").is_err());
		assert!(Prefix::parse("A").is_err());
		assert!(Prefix::parse(&"a".repeat(MAX_PREFIX + 1)).is_err());
	}

	#[test]
	fn empty_prefix_matches_all() {
		let p = Prefix::parse("").unwrap();
		assert!(p.matches(&[0xAB; 32]));
		assert_eq!(p.expected_tries(), 1.0);
	}

	#[test]
	fn finds_working_key() {
		let prefix = Prefix::parse("hm").unwrap();
		let progress = Progress::default();
		let key = search(&prefix, 2, &progress).unwrap().unwrap();
		assert!(key.address().starts_with("hm"));
		assert_eq!(onion::parse(&key.address()).unwrap(), *key.public());
		sign_roundtrip(&key);
	}

	#[test]
	fn stop_cancels() {
		let prefix = Prefix::parse("zzzzzzzzzzzzzzzz").unwrap();
		let progress = Progress::default();
		progress.stop.store(true, Relaxed);
		assert!(search(&prefix, 2, &progress).unwrap().is_none());
	}

	#[test]
	fn advance_matches_slow_path() {
		let seed = Key::generate().unwrap();
		let step = EdwardsPoint::mul_base(&Scalar::from(8u8));
		let mut point = CompressedEdwardsY(*seed.public()).decompress().unwrap();
		for _ in 0..1000 {
			point += step;
		}
		let public = point.compress().to_bytes();
		let key = advance(&seed, 1000, &public).unwrap().unwrap();
		assert_eq!(key.public(), &public);
		assert!(advance(&seed, 999, &public).is_err());
	}

	#[test]
	fn advance_refuses_broken_clamp() {
		let mut secret = [0xFFu8; 64];
		secret[0] = 0xF8;
		secret[31] = 0x7F;
		let seed = Key::from_secret(&secret).unwrap();
		assert!(advance(&seed, 1, seed.public()).unwrap().is_none());
	}
}
