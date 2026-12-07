use super::Finding;

/*
 * These scanners are advisory. They catch the common ways a page phones home, not
 * every way: the server's Content-Security-Policy is what stops the browser.
 */

const URL_ATTRS: [&str; 10] = [
	"src",
	"href",
	"action",
	"formaction",
	"data",
	"poster",
	"background",
	"manifest",
	"cite",
	"xlink:href",
];
const SCHEMES: [&str; 6] = ["http:", "https:", "//", "ws:", "wss:", "ftp:"];
const JS_SCHEMES: [&str; 4] = ["http://", "https://", "ws://", "wss://"];

struct Leak {
	pat: &'static str,
	code: &'static str,
	msg: &'static str,
}

/* `/home/x/` is also a common web path, so it only rates the milder code */
const LEAKS: [Leak; 5] = [
	Leak {
		pat: "file://",
		code: "path-leak",
		msg: "local file URL",
	},
	Leak {
		pat: ":\\Users\\",
		code: "path-leak",
		msg: "Windows home path",
	},
	Leak {
		pat: "/Users/",
		code: "path-leak",
		msg: "macOS home path",
	},
	Leak {
		pat: "/home/",
		code: "home-path",
		msg: "possible Linux home path",
	},
	Leak {
		pat: "sodipodi:docname",
		code: "path-leak",
		msg: "editor metadata",
	},
];

struct Tag<'a> {
	name: String,
	attrs: Vec<(String, &'a str)>,
	end: usize,
}

fn line_of(text: &str, pos: usize) -> usize {
	text.as_bytes()[..pos]
		.iter()
		.filter(|&&b| b == b'\n')
		.count()
		+ 1
}

fn external(url: &str) -> bool {
	/* browsers drop tabs and newlines inside URLs and read backslashes as slashes */
	let url: String = url
		.chars()
		.filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
		.map(|c| {
			if c == '\\' {
				'/'
			} else {
				c.to_ascii_lowercase()
			}
		})
		.collect();
	SCHEMES.iter().any(|s| url.starts_with(s))
}

fn brief(url: &str) -> String {
	url.trim().chars().take(80).collect()
}

struct Lines<'a> {
	text: &'a str,
	pos: usize,
	line: usize,
}

impl Lines<'_> {
	/* positions must not decrease between calls; that keeps a whole scan linear */
	fn at(&mut self, pos: usize) -> usize {
		let skipped = &self.text.as_bytes()[self.pos..pos];
		self.line += skipped.iter().filter(|&&b| b == b'\n').count();
		self.pos = pos;
		self.line
	}
}

type Scan = fn(&str, &str, usize, &mut Vec<Finding>);

pub fn scan_html(path: &str, text: &str, out: &mut Vec<Finding>) {
	let mut lines = Lines {
		text,
		pos: 0,
		line: 1,
	};
	let mut i = 0;
	while let Some(off) = text[i..].find('<') {
		let at = i + off;
		i = at + 1;
		if text[i..].starts_with("!--") {
			i = text[i..].find("-->").map_or(text.len(), |e| i + e + 3);
			continue;
		}
		let Some(tag) = read_tag(text, i) else {
			continue;
		};
		let line = lines.at(at);
		for (attr, value) in &tag.attrs {
			check_attr(path, line, &tag, (attr, value), out);
		}
		i = tag.end;
		let scan: Scan = match tag.name.as_str() {
			"script" => scan_js,
			"style" => scan_css,
			_ => continue,
		};
		let end = find_close(text, tag.end, &tag.name);
		scan(path, &text[tag.end..end], lines.at(tag.end) - 1, out);
		i = end;
	}
}

fn find_close(text: &str, from: usize, name: &str) -> usize {
	let hit = text[from..].match_indices("</").find(|(p, _)| {
		let rest = &text[from + p + 2..];
		rest.get(..name.len())
			.is_some_and(|s| s.eq_ignore_ascii_case(name))
	});
	hit.map_or(text.len(), |(p, _)| from + p)
}

fn read_tag(text: &str, start: usize) -> Option<Tag<'_>> {
	let b = text.as_bytes();
	let mut i = start;
	while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b':') {
		i += 1;
	}
	if i == start {
		return None;
	}
	let mut tag = Tag {
		name: text[start..i].to_ascii_lowercase(),
		attrs: Vec::new(),
		end: i,
	};
	loop {
		i = skip(b, i, |c| c.is_ascii_whitespace() || c == b'/');
		if i >= b.len() || b[i] == b'>' {
			tag.end = (i + 1).min(b.len());
			return Some(tag);
		}
		let name_end = skip(b, i, |c| !c.is_ascii_whitespace() && !b"=>/".contains(&c));
		let name = text[i..name_end].to_ascii_lowercase();
		let (value, next) = read_value(text, name_end);
		tag.attrs.push((name, value));
		/* a lone `=` or similar would otherwise stall the loop */
		i = next.max(i + 1);
	}
}

fn skip(b: &[u8], mut i: usize, f: impl Fn(u8) -> bool) -> usize {
	while i < b.len() && f(b[i]) {
		i += 1;
	}
	i
}

fn read_value(text: &str, at: usize) -> (&str, usize) {
	let b = text.as_bytes();
	let mut i = skip(b, at, |c| c.is_ascii_whitespace());
	if b.get(i) != Some(&b'=') {
		return ("", at);
	}
	i = skip(b, i + 1, |c| c.is_ascii_whitespace());
	match b.get(i) {
		Some(&q) if q == b'"' || q == b'\'' => {
			let end = skip(b, i + 1, |c| c != q);
			(&text[i + 1..end], (end + 1).min(b.len()))
		}
		_ => {
			let end = skip(b, i, |c| !c.is_ascii_whitespace() && c != b'>');
			(&text[i..end], end)
		}
	}
}

fn check_attr(path: &str, line: usize, tag: &Tag, attr: (&str, &str), out: &mut Vec<Finding>) {
	let (name, value) = attr;
	let mut warn = |code: &'static str, what: &str, url: &str| {
		let msg = format!("<{}> {what}: {}", tag.name, brief(url));
		out.push(Finding::new(code, path, line, msg));
	};
	let load = "loads an external resource";
	match name {
		"style" => scan_css(path, value, line - 1, out),
		"ping" if !value.trim().is_empty() => warn("tracker", "pings a tracker", value),
		"srcset" | "imagesrcset" => {
			let urls = value.split(',').filter_map(|c| c.split_whitespace().next());
			urls.filter(|u| external(u))
				.for_each(|u| warn("external-load", load, u));
		}
		"content" if tag.name == "meta" => {
			let lower = value.to_ascii_lowercase();
			let target = lower
				.split_once("url=")
				.map(|(_, u)| u.trim_matches(['\'', '"', ' ']));
			if target.is_some_and(external) {
				warn("redirect", "redirects off-site", value);
			}
		}
		_ if URL_ATTRS.contains(&name) && external(value) => {
			if name == "href" && matches!(tag.name.as_str(), "a" | "area") {
				let msg = format!("link leaves the onion: {}", brief(value));
				out.push(Finding::new("external-link", path, line, msg));
			} else {
				warn("external-load", load, value);
			}
		}
		_ => {}
	}
}

/* `base` is the number of lines before `text` in the file it was cut from. */
pub fn scan_css(path: &str, text: &str, base: usize, out: &mut Vec<Finding>) {
	let lower = text.to_ascii_lowercase();
	for (at, _) in lower.match_indices("url(") {
		let arg = lower[at + 4..].split(')').next().unwrap_or("");
		let url = arg.trim().trim_matches(['\'', '"']);
		if external(url) {
			let msg = format!("stylesheet loads an external resource: {}", brief(url));
			out.push(Finding::new(
				"external-load",
				path,
				base + line_of(text, at),
				msg,
			));
		}
	}
	for (at, _) in lower.match_indices("@import") {
		let arg = lower[at + 7..].split(';').next().unwrap_or("");
		let url = arg.trim().trim_matches(['\'', '"']);
		if external(url) {
			let msg = format!("stylesheet imports an external sheet: {}", brief(url));
			out.push(Finding::new(
				"external-load",
				path,
				base + line_of(text, at),
				msg,
			));
		}
	}
}

pub fn scan_js(path: &str, text: &str, base: usize, out: &mut Vec<Finding>) {
	for scheme in JS_SCHEMES {
		for (at, _) in text.match_indices(scheme) {
			let url = text[at..]
				.split(['\'', '"', '`', ' ', ')', '\n'])
				.next()
				.unwrap_or("");
			let msg = format!(
				"script mentions a URL; make sure it is never fetched: {}",
				brief(url)
			);
			out.push(Finding::new(
				"script-url",
				path,
				base + line_of(text, at),
				msg,
			));
		}
	}
}

pub fn scan_leaks(path: &str, text: &str, out: &mut Vec<Finding>) {
	for leak in &LEAKS {
		for (at, _) in text.match_indices(leak.pat) {
			if !names_a_user(leak.pat, &text[at + leak.pat.len()..]) {
				continue;
			}
			let msg = format!("{} may reveal your account name or disk layout", leak.msg);
			out.push(Finding::new(leak.code, path, line_of(text, at), msg));
		}
	}
}

/* `/home/` alone is an ordinary web path; `/home/alice/` is a home directory */
fn names_a_user(pat: &str, rest: &str) -> bool {
	if !pat.ends_with('/') || pat == "file://" {
		return true;
	}
	let name = rest
		.split(['/', '"', '\'', ' ', '\n', ')', '<'])
		.next()
		.unwrap_or("");
	!name.is_empty() && rest[name.len()..].starts_with('/')
}

#[cfg(test)]
mod tests {
	use super::{super::Level, *};

	fn html(text: &str) -> Vec<Finding> {
		let mut out = Vec::new();
		scan_html("p.html", text, &mut out);
		out
	}

	fn warns(text: &str) -> usize {
		html(text).iter().filter(|f| f.level == Level::Warn).count()
	}

	#[test]
	fn external_loads_warn() {
		let cases = [
			"<script src=\"https://cdn.example/x.js\"></script>",
			"<img src='//example.com/pixel.gif'>",
			"<IMG SRC=HTTP://EXAMPLE.COM/A.PNG>",
			"<link rel=stylesheet href=https://fonts.example/css>",
			"<iframe src=\"http://example.com\"></iframe>",
			"<form action=\"https://example.com/post\">",
			"<img srcset=\"a.png 1x, https://example.com/b.png 2x\">",
			"<a href=/x ping=\"https://track.example/\">x</a>",
			"<meta http-equiv=refresh content=\"0; URL=https://example.com\">",
			"<img src=\"\\\\example.com\\a.png\">",
			"<img src=\" ht\ntps://example.com/a.png\">",
			"<base href=\"https://example.com/\">",
			"<div style=\"background:url(https://example.com/a.png)\">",
			"<style>@import 'https://example.com/a.css';</style>",
			"<style>body{background:URL( \"//example.com/a.png\" )}</style>",
			"<svg><image xlink:href=\"https://example.com/a.png\"/></svg>",
		];
		for case in cases {
			assert_eq!(warns(case), 1, "{case}");
		}
	}

	#[test]
	fn local_references_are_quiet() {
		let cases = [
			"<img src=a.png><img src='/img/b.png'><script src=\"./app.js\"></script>",
			"<a href=\"#top\">top</a><a href='page.html'>next</a>",
			"<!-- <img src=https://example.com/a.png> -->",
			"<style>body{background:url(img/bg.png)}</style>",
			"<img src=\"data:image/png;base64,AAAA\">",
			"<p>see https://example.com in plain text</p>",
			"< notatag src=https://example.com >",
			"<img src",
			"<img src=",
			"<img =",
			"<",
		];
		for case in cases {
			assert!(html(case).is_empty(), "{case}: {:?}", html(case));
		}
	}

	#[test]
	fn outbound_links_are_info() {
		let out = html("<p>\n<a href=\"https://example.com\">out</a>");
		assert_eq!(out.len(), 1);
		assert_eq!((out[0].level, out[0].line), (Level::Info, 2));
	}

	#[test]
	fn inline_script_urls_are_info_with_lines() {
		let out = html("<html>\n<script>\nfetch('https://api.example/x')\n</script>\n<p>");
		assert_eq!(out.len(), 1);
		assert_eq!((out[0].level, out[0].line), (Level::Info, 3));
	}

	#[test]
	fn unterminated_input_terminates() {
		for case in [
			"<script>var a = 'https://x.example",
			"<style>url(",
			"<a href='x",
			"<!--",
		] {
			html(case);
		}
	}

	#[test]
	fn leaks() {
		let mut out = Vec::new();
		let text = "a /home/alice/site/x.png\nb href=\"/home/\"\nc C:\\Users\\bob\\x\nd file:///x";
		scan_leaks("x.css", text, &mut out);
		let got: Vec<_> = out.iter().map(|f| (f.line, f.level)).collect();
		assert_eq!(got, [(4, Level::Warn), (3, Level::Warn), (1, Level::Info)]);
	}
}
