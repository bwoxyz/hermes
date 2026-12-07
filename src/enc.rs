const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn b32(data: &[u8]) -> String {
	let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
	let (mut acc, mut bits) = (0u32, 0u32);
	for &b in data {
		acc = (acc << 8) | u32::from(b);
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			out.push(B32[((acc >> bits) & 31) as usize] as char);
		}
	}
	if bits > 0 {
		out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
	}
	out
}

pub fn b32_val(c: u8) -> Option<u8> {
	match c {
		b'a'..=b'z' => Some(c - b'a'),
		b'2'..=b'7' => Some(c - b'2' + 26),
		_ => None,
	}
}

pub fn b32_decode(s: &str) -> Option<Vec<u8>> {
	let mut out = Vec::with_capacity(s.len() * 5 / 8);
	let (mut acc, mut bits) = (0u32, 0u32);
	for c in s.bytes() {
		acc = (acc << 5) | u32::from(b32_val(c)?);
		bits += 5;
		if bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
		}
	}
	/* leftover bits must be zero or two strings would decode to the same bytes */
	if acc & ((1 << bits) - 1) != 0 {
		return None;
	}
	Some(out)
}

pub fn b64(data: &[u8]) -> String {
	let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
	for chunk in data.chunks(3) {
		let mut v = [0u8; 3];
		v[..chunk.len()].copy_from_slice(chunk);
		let n = u32::from(v[0]) << 16 | u32::from(v[1]) << 8 | u32::from(v[2]);
		for i in 0..4 {
			if i <= chunk.len() {
				out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
			} else {
				out.push('=');
			}
		}
	}
	out
}

fn b64_val(c: u8) -> Option<u8> {
	B64.iter().position(|&x| x == c).map(|i| i as u8)
}

/* Padding is optional; anything else out of place is refused. */
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
	let s = s.trim_end_matches('=').as_bytes();
	if s.len() % 4 == 1 {
		return None;
	}
	let mut out = Vec::with_capacity(s.len() * 3 / 4);
	let (mut acc, mut bits) = (0u32, 0u32);
	for &c in s {
		acc = (acc << 6) | u32::from(b64_val(c)?);
		bits += 6;
		if bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
		}
	}
	Some(out)
}

pub fn hex(data: &[u8]) -> String {
	let mut out = String::with_capacity(data.len() * 2);
	for &b in data {
		out.push(HEX[usize::from(b >> 4)] as char);
		out.push(HEX[usize::from(b & 15)] as char);
	}
	out
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
	let s = s.as_bytes();
	if !s.len().is_multiple_of(2) {
		return None;
	}
	s.chunks(2)
		.map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?))
		.collect()
}

fn nibble(c: u8) -> Option<u8> {
	match c {
		b'0'..=b'9' => Some(c - b'0'),
		b'a'..=b'f' => Some(c - b'a' + 10),
		_ => None,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn b32_rfc4648() {
		let cases = [
			("", ""),
			("f", "my"),
			("fo", "mzxq"),
			("foo", "mzxw6"),
			("foob", "mzxw6yq"),
			("fooba", "mzxw6ytb"),
			("foobar", "mzxw6ytboi"),
		];
		for (plain, enc) in cases {
			assert_eq!(b32(plain.as_bytes()), enc);
			assert_eq!(b32_decode(enc).unwrap(), plain.as_bytes());
		}
	}

	#[test]
	fn b32_rejects_noise() {
		assert!(b32_decode("MZXQ").is_none());
		assert!(b32_decode("mz1q").is_none());
		assert!(b32_decode("mz").is_none());
	}

	#[test]
	fn b64_rfc4648() {
		let cases = [
			("", ""),
			("f", "Zg=="),
			("fo", "Zm8="),
			("foo", "Zm9v"),
			("foob", "Zm9vYg=="),
			("fooba", "Zm9vYmE="),
			("foobar", "Zm9vYmFy"),
		];
		for (plain, enc) in cases {
			assert_eq!(b64(plain.as_bytes()), enc);
		}
	}

	#[test]
	fn b64_decodes_what_it_encodes() {
		for text in ["", "f", "fo", "foo", "foob", "user:p\u{e4}ss:word"] {
			assert_eq!(b64_decode(&b64(text.as_bytes())).unwrap(), text.as_bytes());
		}
		assert_eq!(b64_decode("Zm9vYg").unwrap(), b"foob");
		for bad in ["Z", "Zm9v!", "Zm 9v", "Zm9vY"] {
			assert_eq!(b64_decode(bad), None, "{bad}");
		}
	}

	#[test]
	fn hex_roundtrip() {
		let data = [0x00, 0x7f, 0x80, 0xff];
		assert_eq!(hex(&data), "007f80ff");
		assert_eq!(unhex("007f80ff").unwrap(), data);
		assert!(unhex("0").is_none());
		assert!(unhex("0G").is_none());
	}
}
