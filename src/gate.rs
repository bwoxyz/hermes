use std::{
	sync::{
		Mutex,
		atomic::{AtomicU64, Ordering::Relaxed},
	},
	time::Instant,
};

use hyper::{
	HeaderMap,
	header::{self, HeaderValue},
};
use zeroize::Zeroizing;

use crate::enc;

/*
 * The shared phrase, asked for with HTTP Basic authentication (RFC 7617). Inside an
 * onion connection that is safe: the connection is already encrypted end to end.
 * The browser shows its own prompt, so the site needs no login page and no script.
 *
 * Tor hides who is asking, so guesses cannot be counted per visitor. They are counted
 * for everyone together instead: at most a burst of BURST checks, refilled at
 * PER_SEC. A connection that has shown the phrase once is not checked again, so a
 * page with many files costs a visitor a handful of checks, not hundreds. The price
 * is that someone hammering the gate can make it answer "busy" to newcomers.
 */

const BURST: f64 = 40.0;
const PER_SEC: f64 = 10.0;

pub const CHALLENGE: &str = "Basic realm=\"site\", charset=\"UTF-8\"";

#[derive(Debug, PartialEq)]
pub enum Verdict {
	Open,
	/* no phrase, or a wrong one: ask */
	Ask,
	/* too many checks lately; this one was not looked at */
	Busy,
}

pub struct Gate {
	/* differs for every gate, so a connection let in by an old phrase is asked again */
	id: u64,
	want: blake3::Hash,
	bucket: Mutex<(f64, Instant)>,
}

impl Gate {
	pub fn new(phrase: &str) -> Gate {
		static NEXT: AtomicU64 = AtomicU64::new(1);
		Gate {
			id: NEXT.fetch_add(1, Relaxed),
			want: blake3::hash(phrase.as_bytes()),
			bucket: Mutex::new((BURST, Instant::now())),
		}
	}

	pub fn id(&self) -> u64 {
		self.id
	}

	fn spend(&self, now: Instant) -> bool {
		let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
		let (left, at) = *bucket;
		let left = (left + now.duration_since(at).as_secs_f64() * PER_SEC).min(BURST);
		let ok = left >= 1.0;
		*bucket = (if ok { left - 1.0 } else { left }, now);
		ok
	}

	pub fn check(&self, headers: &HeaderMap) -> Verdict {
		let Some(value) = headers.get(header::AUTHORIZATION) else {
			return Verdict::Ask;
		};
		if !self.spend(Instant::now()) {
			return Verdict::Busy;
		}
		/* blake3::Hash compares in constant time */
		match password(value) {
			Some(given) if blake3::hash(&given) == self.want => Verdict::Open,
			_ => Verdict::Ask,
		}
	}
}

/* "Basic base64(user:password)". The user name is ignored: there is one phrase for all. */
fn password(value: &HeaderValue) -> Option<Zeroizing<Vec<u8>>> {
	let (scheme, blob) = value.to_str().ok()?.split_once(' ')?;
	if !scheme.eq_ignore_ascii_case("basic") {
		return None;
	}
	let raw = Zeroizing::new(enc::b64_decode(blob.trim())?);
	let colon = raw.iter().position(|&b| b == b':')?;
	Some(Zeroizing::new(raw[colon + 1..].to_vec()))
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use super::*;

	fn with(user: &str, pass: &str) -> HeaderMap {
		let blob = enc::b64(format!("{user}:{pass}").as_bytes());
		let mut headers = HeaderMap::new();
		headers.insert(
			header::AUTHORIZATION,
			format!("Basic {blob}").parse().unwrap(),
		);
		headers
	}

	#[test]
	fn only_the_phrase_opens() {
		let gate = Gate::new("open sesame: 山");
		assert_eq!(gate.check(&HeaderMap::new()), Verdict::Ask);
		assert_eq!(gate.check(&with("", "open sesame: 山")), Verdict::Open);
		assert_eq!(
			gate.check(&with("anyone", "open sesame: 山")),
			Verdict::Open
		);
		assert_eq!(gate.check(&with("", "open sesame")), Verdict::Ask);
		assert_eq!(gate.check(&with("open sesame: 山", "")), Verdict::Ask);
		for bad in ["Bearer abc", "Basic", "Basic !!!", "Basic Zm9v"] {
			let mut headers = HeaderMap::new();
			headers.insert(header::AUTHORIZATION, bad.parse().unwrap());
			assert_eq!(gate.check(&headers), Verdict::Ask, "{bad}");
		}
	}

	#[test]
	fn guesses_run_out_and_come_back() {
		let gate = Gate::new("correct horse");
		let wrong = with("", "nope");
		for _ in 0..BURST as usize {
			assert_eq!(gate.check(&wrong), Verdict::Ask);
		}
		assert_eq!(gate.check(&wrong), Verdict::Busy);
		/* a busy gate does not look at the phrase at all, right or wrong */
		assert_eq!(gate.check(&with("", "correct horse")), Verdict::Busy);
		/* asking without a phrase costs nothing */
		assert_eq!(gate.check(&HeaderMap::new()), Verdict::Ask);
		let later = Instant::now() + Duration::from_secs(1);
		assert!(gate.spend(later));
	}

	#[test]
	fn every_gate_is_its_own() {
		assert_ne!(Gate::new("same").id(), Gate::new("same").id());
	}
}
