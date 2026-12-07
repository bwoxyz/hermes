use crate::{Error, Result};

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/* ancillary PNG chunks that only affect rendering; every other ancillary chunk goes */
const PNG_KEEP: [&[u8; 4]; 14] = [
	b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"bKGD", b"pHYs", b"sPLT", b"hIST",
	b"acTL", b"fcTL", b"fdAT", b"cICP",
];

const SOS: u8 = 0xDA;
const EOI: u8 = 0xD9;

pub struct Stripped {
	pub data: Vec<u8>,
	pub removed: usize,
}

pub fn is_jpeg(d: &[u8]) -> bool {
	d.starts_with(&[0xFF, 0xD8, 0xFF])
}

pub fn is_png(d: &[u8]) -> bool {
	d.starts_with(PNG_SIG)
}

fn short() -> Error {
	Error::bad("file ends in the middle of a block")
}

pub fn strip_png(d: &[u8]) -> Result<Stripped> {
	if !is_png(d) {
		return Err(Error::bad("not a PNG"));
	}
	let mut out = Stripped {
		data: d[..8].to_vec(),
		removed: 0,
	};
	let mut i = 8;
	loop {
		let head = d.get(i..i + 8).ok_or_else(short)?;
		let len = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
		let kind: &[u8; 4] = head[4..].try_into().unwrap();
		let end = len
			.checked_add(12)
			.and_then(|n| n.checked_add(i))
			.ok_or_else(short)?;
		let chunk = d.get(i..end).ok_or_else(short)?;
		/* PNG §5.4: bit 5 of the first type byte is clear for critical chunks */
		if kind[0] & 0x20 == 0 || PNG_KEEP.contains(&kind) {
			out.data.extend_from_slice(chunk);
		} else {
			out.removed += 1;
		}
		i = end;
		if kind == b"IEND" {
			break;
		}
	}
	/* anything after IEND is invisible to viewers and a classic hiding place */
	out.removed += usize::from(i < d.len());
	Ok(out)
}

pub fn strip_jpeg(d: &[u8]) -> Result<Stripped> {
	if !is_jpeg(d) {
		return Err(Error::bad("not a JPEG"));
	}
	let mut out = Stripped {
		data: d[..2].to_vec(),
		removed: 0,
	};
	let mut i = 2;
	loop {
		let (marker, at) = next_marker(d, i)?;
		if marker == EOI {
			out.data.extend_from_slice(&[0xFF, EOI]);
			out.removed += usize::from(at + 1 < d.len());
			return Ok(out);
		}
		i = segment(d, at, marker, &mut out)?;
		if marker == SOS {
			let end = scan_end(d, i);
			out.data.extend_from_slice(&d[i..end]);
			i = end;
		}
	}
}

/* Returns the marker code and the index of that code, skipping 0xFF fill bytes. */
fn next_marker(d: &[u8], mut i: usize) -> Result<(u8, usize)> {
	if d.get(i) != Some(&0xFF) {
		return Err(Error::bad("expected a JPEG marker"));
	}
	while d.get(i) == Some(&0xFF) {
		i += 1;
	}
	let marker = *d.get(i).ok_or_else(short)?;
	Ok((marker, i))
}

/* Copies or drops the segment whose marker code sits at `at`; returns the next index. */
fn segment(d: &[u8], at: usize, marker: u8, out: &mut Stripped) -> Result<usize> {
	/* RSTn and TEM stand alone, without a length field */
	if matches!(marker, 0xD0..=0xD7 | 0x01) {
		out.data.extend_from_slice(&[0xFF, marker]);
		return Ok(at + 1);
	}
	let len = d.get(at + 1..at + 3).ok_or_else(short)?;
	let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
	if len < 2 {
		return Err(Error::bad("JPEG segment shorter than its own length field"));
	}
	let end = at + 1 + len;
	let body = d.get(at + 3..end).ok_or_else(short)?;
	match keep(marker, body) {
		Keep::Whole => {
			out.data.extend_from_slice(&[0xFF, marker]);
			out.data.extend_from_slice(&d[at + 1..end]);
		}
		Keep::JfifHead => {
			/* a JFIF thumbnail can show the picture as it was before cropping */
			out.data.extend_from_slice(&[0xFF, marker, 0, 16]);
			out.data.extend_from_slice(&body[..12]);
			out.data.extend_from_slice(&[0, 0]);
			out.removed += 1;
		}
		Keep::Drop => out.removed += 1,
	}
	Ok(end)
}

enum Keep {
	Whole,
	JfifHead,
	Drop,
}

fn keep(marker: u8, body: &[u8]) -> Keep {
	let has = |tag: &[u8]| body.starts_with(tag);
	match marker {
		0xE0 if has(b"JFIF\0") && body.len() == 14 && body[12..] == [0, 0] => Keep::Whole,
		0xE0 if has(b"JFIF\0") && body.len() >= 14 => Keep::JfifHead,
		/* colour profile and Adobe transform flag: needed to decode colours correctly */
		0xE2 if has(b"ICC_PROFILE\0") => Keep::Whole,
		0xEE if has(b"Adobe") => Keep::Whole,
		/* remaining APPn (EXIF, XMP, IPTC, maker notes) and COM */
		0xE0..=0xEF | 0xFE => Keep::Drop,
		_ => Keep::Whole,
	}
}

/* Entropy-coded data runs until the first 0xFF that is not a stuffed byte or RSTn. */
fn scan_end(d: &[u8], mut i: usize) -> usize {
	while i + 1 < d.len() {
		if d[i] == 0xFF && !matches!(d[i + 1], 0x00 | 0xD0..=0xD7) {
			return i;
		}
		i += 1;
	}
	d.len()
}

#[cfg(test)]
mod tests {
	use super::*;

	fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
		let len = (body.len() + 2) as u16;
		[&[0xFF, marker][..], &len.to_be_bytes(), body].concat()
	}

	fn jpeg(extra: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
		let mut d = vec![0xFF, 0xD8];
		d.extend(seg(0xE0, b"JFIF\0\x01\x02\x00\x00\x48\x00\x48\x00\x00"));
		for s in extra {
			d.extend_from_slice(s);
		}
		d.extend(seg(0xDB, &[0; 65]));
		d.extend(seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
		d.extend(seg(SOS, &[1, 1, 0, 0, 63, 0]));
		d.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, EOI]);
		d.extend_from_slice(tail);
		d
	}

	fn contains(d: &[u8], needle: &[u8]) -> bool {
		d.windows(needle.len()).any(|w| w == needle)
	}

	#[test]
	fn jpeg_clean_is_untouched() {
		let d = jpeg(&[], b"");
		let s = strip_jpeg(&d).unwrap();
		assert_eq!(s.removed, 0);
		assert_eq!(s.data, d);
	}

	#[test]
	fn jpeg_metadata_removed() {
		let extra = [
			seg(0xE1, b"Exif\0\0GPS 35.6895N 139.6917E"),
			seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>"),
			seg(0xED, b"Photoshop 3.0\0IPTC"),
			seg(0xFE, b"shot on my phone"),
			seg(0xE2, b"MPF\0second picture"),
			seg(0xE2, b"ICC_PROFILE\0\x01\x01profile"),
		];
		let s = strip_jpeg(&jpeg(&extra, b"TRAILING SECRET")).unwrap();
		assert_eq!(s.removed, 6);
		for gone in [
			&b"GPS"[..],
			b"xmpmeta",
			b"IPTC",
			b"phone",
			b"MPF",
			b"TRAILING",
		] {
			assert!(!contains(&s.data, gone));
		}
		assert!(contains(&s.data, b"ICC_PROFILE"));
		assert_eq!(
			s.data,
			jpeg(&[seg(0xE2, b"ICC_PROFILE\0\x01\x01profile")], b"")
		);
	}

	#[test]
	fn jfif_thumbnail_removed() {
		let mut d = vec![0xFF, 0xD8];
		d.extend(seg(0xE0, b"JFIF\0\x01\x02\x00\x00\x48\x00\x48\x01\x01RGB"));
		d.extend_from_slice(&[0xFF, EOI]);
		let s = strip_jpeg(&d).unwrap();
		assert_eq!(s.removed, 1);
		assert!(!contains(&s.data, b"RGB"));
		assert_eq!(s.data.len(), 2 + 18 + 2);
		assert_eq!(strip_jpeg(&s.data).unwrap().removed, 0);
	}

	#[test]
	fn jpeg_truncation_is_an_error() {
		let d = jpeg(&[seg(0xE1, b"Exif\0\0data")], b"");
		for cut in [3, 4, 5, 21, 30] {
			assert!(strip_jpeg(&d[..cut]).is_err(), "cut at {cut}");
		}
		assert!(strip_jpeg(&d[..d.len() - 2]).is_err());
		assert!(strip_jpeg(b"GIF89a").is_err());
	}

	fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
		let len = (body.len() as u32).to_be_bytes();
		[&len[..], kind, body, &[0xAA; 4]].concat()
	}

	fn png(extra: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
		let mut d = PNG_SIG.to_vec();
		d.extend(chunk(b"IHDR", &[0; 13]));
		for c in extra {
			d.extend_from_slice(c);
		}
		d.extend(chunk(b"IDAT", b"pixels"));
		d.extend(chunk(b"IEND", b""));
		d.extend_from_slice(tail);
		d
	}

	#[test]
	fn png_metadata_removed() {
		let extra = [
			chunk(b"tEXt", b"Author\0alice"),
			chunk(b"iTXt", b"XML:com.adobe.xmp\0..."),
			chunk(b"eXIf", b"MM\0*"),
			chunk(b"tIME", &[7, 0xEA, 12, 5, 10, 0, 0]),
			chunk(b"gAMA", &[0, 0, 0xB1, 0x8F]),
			chunk(b"prVt", b"private"),
		];
		let s = strip_png(&png(&extra, b"HIDDEN")).unwrap();
		assert_eq!(s.removed, 6);
		assert_eq!(s.data, png(&[chunk(b"gAMA", &[0, 0, 0xB1, 0x8F])], b""));
	}

	#[test]
	fn png_truncation_is_an_error() {
		let d = png(&[], b"");
		for cut in [8, 12, 20, d.len() - 1] {
			assert!(strip_png(&d[..cut]).is_err(), "cut at {cut}");
		}
		let mut huge = PNG_SIG.to_vec();
		huge.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, b'I', b'D', b'A', b'T']);
		assert!(strip_png(&huge).is_err());
	}
}
