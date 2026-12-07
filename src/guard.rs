pub mod image;
pub mod markup;

use std::fmt;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
	Info,
	Warn,
}

/* `code` is a stable name for the kind of finding, so a front end can translate it. */
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
	pub level: Level,
	pub code: &'static str,
	pub path: String,
	pub line: usize,
	pub msg: String,
}

impl Finding {
	pub fn new(code: &'static str, path: &str, line: usize, msg: impl Into<String>) -> Finding {
		let level = if INFO.contains(&code) {
			Level::Info
		} else {
			Level::Warn
		};
		Finding {
			level,
			code,
			path: path.to_string(),
			line,
			msg: msg.into(),
		}
	}
}

impl fmt::Display for Finding {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let level = match self.level {
			Level::Info => "info",
			Level::Warn => "warn",
		};
		match self.line {
			0 => write!(f, "{level}  {}: {}", self.path, self.msg),
			n => write!(f, "{level}  {}:{n}: {}", self.path, self.msg),
		}
	}
}

/* findings that need no action from the author; every other code is a warning */
const INFO: [&str; 5] = [
	"external-link",
	"script-url",
	"home-path",
	"metadata-removed",
	"not-published",
];

/* formats whose metadata we cannot remove; the author has to clean these by hand */
const OPAQUE: &[&str] = &[
	"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "epub", "mp3", "m4a",
	"flac", "ogg", "opus", "wav", "mp4", "m4v", "mov", "avi", "mkv", "webm", "webp", "heic",
	"heif", "avif", "tif", "tiff", "psd", "zip", "gif",
];

/* Strips what can be stripped, reports what cannot. Returns the bytes to publish. */
pub fn clean(path: &str, data: Vec<u8>, out: &mut Vec<Finding>) -> Vec<u8> {
	if image::is_jpeg(&data) {
		return strip(path, data, image::strip_jpeg, out);
	}
	if image::is_png(&data) {
		return strip(path, data, image::strip_png, out);
	}
	let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
	if OPAQUE.contains(&ext.as_str()) {
		let msg = "may carry metadata (author, device, GPS) that hermes cannot remove";
		out.push(Finding::new("opaque-format", path, 0, msg));
		return data;
	}
	if let Ok(text) = std::str::from_utf8(&data) {
		match ext.as_str() {
			"html" | "htm" | "xhtml" | "svg" | "xml" => markup::scan_html(path, text, out),
			"css" => markup::scan_css(path, text, 0, out),
			"js" | "mjs" => markup::scan_js(path, text, 0, out),
			_ => {}
		}
		markup::scan_leaks(path, text, out);
	}
	data
}

type Strip = fn(&[u8]) -> crate::Result<image::Stripped>;

fn strip(path: &str, data: Vec<u8>, f: Strip, out: &mut Vec<Finding>) -> Vec<u8> {
	match f(&data) {
		Ok(s) if s.removed == 0 => data,
		Ok(s) => {
			/* dropping EXIF also drops the orientation tag a camera may have set */
			let hint = if image::is_jpeg(&data) {
				"; re-export it if it now looks rotated"
			} else {
				""
			};
			let msg = format!("removed {} metadata block(s){hint}", s.removed);
			out.push(Finding::new("metadata-removed", path, 0, msg));
			s.data
		}
		Err(e) => {
			let msg = format!("damaged image, metadata not removed ({e})");
			out.push(Finding::new("damaged-image", path, 0, msg));
			data
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn opaque_formats_warn() {
		let mut out = Vec::new();
		let data = clean("paper.PDF", b"%PDF-1.7".to_vec(), &mut out);
		assert_eq!(data, b"%PDF-1.7");
		assert_eq!(out.len(), 1);
		assert_eq!(out[0].level, Level::Warn);
	}

	#[test]
	fn image_sniffed_by_content() {
		let mut out = Vec::new();
		let broken = vec![0xFF, 0xD8, 0xFF, 0xE1];
		clean("photo.txt", broken, &mut out);
		assert_eq!(out[0].level, Level::Warn);
	}

	#[test]
	fn clean_page_is_quiet() {
		let mut out = Vec::new();
		let page = b"<!doctype html><link rel=stylesheet href=site.css><img src='/a.png'>";
		clean("index.html", page.to_vec(), &mut out);
		assert!(out.is_empty(), "{out:?}");
	}
}
