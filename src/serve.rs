use std::{
	collections::HashMap,
	convert::Infallible,
	io,
	sync::{
		Arc, RwLock,
		atomic::{AtomicU64, Ordering::Relaxed},
	},
	time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
	Method, Request, Response, StatusCode,
	body::Incoming,
	header::{self, HeaderName, HeaderValue},
	server::conn::http1,
	service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::Semaphore;

use crate::{
	enc,
	gate::{self, Gate, Verdict},
	net::{Listener, Stream},
	proxy::{self, Proxy},
	stage::File,
};

const MAX_CONNS: usize = 256;
const MAX_HEAD: usize = 16 << 10;
const HEAD_TIMEOUT: Duration = Duration::from_secs(20);
const CONN_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/*
 * The policy lets a page use its own files and inline code, and nothing else, so a
 * forgotten CDN link cannot make a visitor's browser contact a third party.
 */
pub(crate) const HEADERS: [(&str, &str); 5] = [
	(
		"content-security-policy",
		"default-src 'self' 'unsafe-inline' data: blob:; \
		 frame-ancestors 'none'; form-action 'self'; base-uri 'self'",
	),
	("referrer-policy", "no-referrer"),
	("x-content-type-options", "nosniff"),
	("x-frame-options", "DENY"),
	("cross-origin-resource-policy", "same-origin"),
];

const TEXT: &str = "text/plain; charset=utf-8";
const MIME: [(&str, &str); 28] = [
	("html", "text/html; charset=utf-8"),
	("htm", "text/html; charset=utf-8"),
	("css", "text/css; charset=utf-8"),
	("js", "text/javascript; charset=utf-8"),
	("mjs", "text/javascript; charset=utf-8"),
	("json", "application/json"),
	("txt", TEXT),
	("md", TEXT),
	("xml", "application/xml"),
	("atom", "application/atom+xml"),
	("rss", "application/rss+xml"),
	("svg", "image/svg+xml"),
	("png", "image/png"),
	("jpg", "image/jpeg"),
	("jpeg", "image/jpeg"),
	("gif", "image/gif"),
	("webp", "image/webp"),
	("avif", "image/avif"),
	("ico", "image/x-icon"),
	("woff", "font/woff"),
	("woff2", "font/woff2"),
	("ttf", "font/ttf"),
	("mp3", "audio/mpeg"),
	("ogg", "audio/ogg"),
	("mp4", "video/mp4"),
	("webm", "video/webm"),
	("pdf", "application/pdf"),
	("wasm", "application/wasm"),
];

pub type Body = BoxBody<Bytes, hyper::Error>;
pub type Reply = Response<Body>;
type Plain = Response<Full<Bytes>>;

/* What answers the requests: files held in memory, or an app running on this computer. */
pub enum Origin {
	Site(Site),
	Proxy(Proxy),
}

impl Origin {
	fn host(&self) -> &str {
		match self {
			Origin::Site(site) => &site.host,
			Origin::Proxy(proxy) => proxy.host(),
		}
	}
}

/*
 * What the server is answering with right now. Swapping it puts a new version of the
 * site on air between two requests, without restarting tor. The count is kept in
 * memory only; nothing about a request is ever written down.
 */
#[derive(Default)]
pub struct Shelf {
	origin: RwLock<Option<Arc<Origin>>>,
	gate: RwLock<Option<Arc<Gate>>>,
	hits: AtomicU64,
}

impl Shelf {
	pub fn set(&self, origin: Origin) {
		*self.origin.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(origin));
	}

	pub fn clear(&self) {
		*self.origin.write().unwrap_or_else(|e| e.into_inner()) = None;
	}

	/* Asks every visitor for `phrase` from the next request on; `None` opens the site. */
	pub fn set_gate(&self, phrase: Option<&str>) {
		let gate = phrase.map(|p| Arc::new(Gate::new(p)));
		*self.gate.write().unwrap_or_else(|e| e.into_inner()) = gate;
	}

	fn gate(&self) -> Option<Arc<Gate>> {
		self.gate.read().unwrap_or_else(|e| e.into_inner()).clone()
	}

	pub fn hits(&self) -> u64 {
		self.hits.load(Relaxed)
	}

	fn get(&self) -> Option<Arc<Origin>> {
		self.origin
			.read()
			.unwrap_or_else(|e| e.into_inner())
			.clone()
	}
}

pub(crate) fn full(body: Full<Bytes>) -> Body {
	body.map_err(|never| match never {}).boxed()
}

/* a request for any other name reached us by some route we did not publish */
pub(crate) fn host_is<B>(req: &Request<B>, host: &str) -> bool {
	let got = req
		.headers()
		.get(header::HOST)
		.and_then(|h| h.to_str().ok());
	got.is_some_and(|h| {
		h.strip_suffix(":80")
			.unwrap_or(h)
			.eq_ignore_ascii_case(host)
	})
}

struct Asset {
	body: Bytes,
	mime: &'static str,
	etag: HeaderValue,
}

/* Every byte a visitor can get lives in this map; requests never touch the disk. */
pub struct Site {
	host: String,
	assets: HashMap<String, Asset>,
}

impl Site {
	pub fn new(host: &str, files: Vec<File>) -> Site {
		let asset = |f: File| {
			let etag = format!("\"{}\"", enc::hex(&f.hash[..16]));
			let etag = HeaderValue::from_str(&etag).expect("hex digits are a valid header value");
			let asset = Asset {
				mime: mime(&f.path),
				etag,
				body: Bytes::from(f.data),
			};
			(f.path, asset)
		};
		Site {
			host: host.to_ascii_lowercase(),
			assets: files.into_iter().map(asset).collect(),
		}
	}
}

fn mime(path: &str) -> &'static str {
	let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
	MIME.iter()
		.find(|(e, _)| *e == ext)
		.map_or("application/octet-stream", |(_, m)| m)
}

fn reply(code: StatusCode, mime: &'static str, body: Bytes) -> Plain {
	let mut res = Response::new(Full::new(body));
	*res.status_mut() = code;
	let h = res.headers_mut();
	for (name, value) in HEADERS {
		h.insert(
			HeaderName::from_static(name),
			HeaderValue::from_static(value),
		);
	}
	h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
	res
}

pub(crate) fn status(code: StatusCode) -> Plain {
	let text = format!(
		"{} {}\n",
		code.as_u16(),
		code.canonical_reason().unwrap_or("")
	);
	reply(code, TEXT, Bytes::from(text))
}

/* Turns a request path into a map key. The result is never used as a file path. */
pub(crate) fn decode(raw: &str) -> Option<String> {
	let raw = raw.strip_prefix('/')?.as_bytes();
	let mut out = Vec::with_capacity(raw.len());
	let hex = |i: usize| raw.get(i).and_then(|&c| (c as char).to_digit(16));
	let mut i = 0;
	while i < raw.len() {
		let mut b = raw[i];
		if b == b'%' {
			b = (hex(i + 1)? * 16 + hex(i + 2)?) as u8;
			i += 2;
		}
		if b == 0 {
			return None;
		}
		out.push(b);
		i += 1;
	}
	String::from_utf8(out).ok()
}

pub fn respond<B>(site: &Site, req: &Request<B>) -> Plain {
	if !host_is(req, &site.host) {
		return status(StatusCode::MISDIRECTED_REQUEST);
	}
	if !matches!(*req.method(), Method::GET | Method::HEAD) {
		let mut res = status(StatusCode::METHOD_NOT_ALLOWED);
		res.headers_mut()
			.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
		return res;
	}
	let Some(mut path) = decode(req.uri().path()) else {
		return status(StatusCode::BAD_REQUEST);
	};
	if path.is_empty() || path.ends_with('/') {
		path.push_str("index.html");
	}
	match site.assets.get(&path) {
		Some(asset) => send(asset, req),
		None => miss(site, req.uri().path(), &path),
	}
}

fn send<B>(asset: &Asset, req: &Request<B>) -> Plain {
	let fresh = req.headers().get(header::IF_NONE_MATCH) == Some(&asset.etag);
	let mut res = match (fresh, req.method() == Method::HEAD) {
		(true, _) => reply(StatusCode::NOT_MODIFIED, asset.mime, Bytes::new()),
		(false, true) => reply(StatusCode::OK, asset.mime, Bytes::new()),
		(false, false) => reply(StatusCode::OK, asset.mime, asset.body.clone()),
	};
	let h = res.headers_mut();
	h.insert(header::ETAG, asset.etag.clone());
	h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
	if !fresh {
		h.insert(header::CONTENT_LENGTH, HeaderValue::from(asset.body.len()));
	}
	res
}

/* `/docs` gets a redirect to `/docs/` so relative links on the page resolve. */
fn miss(site: &Site, raw: &str, path: &str) -> Plain {
	let target = HeaderValue::from_str(&format!("{raw}/"));
	match target {
		Ok(target) if site.assets.contains_key(&format!("{path}/index.html")) => {
			let mut res = status(StatusCode::MOVED_PERMANENTLY);
			res.headers_mut().insert(header::LOCATION, target);
			res
		}
		_ => status(StatusCode::NOT_FOUND),
	}
}

pub async fn run(shelf: Arc<Shelf>, listener: Listener) -> io::Result<()> {
	let slots = Arc::new(Semaphore::new(MAX_CONNS));
	loop {
		let Ok(slot) = slots.clone().acquire_owned().await else {
			return Err(io::Error::other("connection limiter closed"));
		};
		let stream = match listener.accept().await {
			Ok(stream) => stream,
			Err(_) => {
				/* usually fd exhaustion; back off instead of spinning or dying */
				tokio::time::sleep(Duration::from_millis(100)).await;
				continue;
			}
		};
		let shelf = shelf.clone();
		tokio::spawn(async move {
			handle(shelf, stream).await;
			drop(slot);
		});
	}
}

/*
 * `None` lets the request through. `known` is the gate this connection has already
 * shown the phrase to; a gate set later has another id and asks again.
 */
fn turned_away<B>(gate: &Gate, host: &str, req: &Request<B>, known: &AtomicU64) -> Option<Plain> {
	/* a request that came by a route we did not publish gets no guess at all */
	if !host_is(req, host) {
		return Some(status(StatusCode::MISDIRECTED_REQUEST));
	}
	if known.load(Relaxed) == gate.id() {
		return None;
	}
	match gate.check(req.headers()) {
		Verdict::Open => {
			known.store(gate.id(), Relaxed);
			None
		}
		Verdict::Busy => Some(status(StatusCode::TOO_MANY_REQUESTS)),
		Verdict::Ask => {
			let mut res = status(StatusCode::UNAUTHORIZED);
			let h = res.headers_mut();
			h.insert(
				header::WWW_AUTHENTICATE,
				HeaderValue::from_static(gate::CHALLENGE),
			);
			h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
			Some(res)
		}
	}
}

async fn answer(shelf: &Shelf, mut req: Request<Incoming>, known: &AtomicU64) -> Reply {
	let origin = shelf.get();
	if let (Some(gate), Some(origin)) = (shelf.gate(), &origin) {
		if let Some(res) = turned_away(&gate, origin.host(), &req, known) {
			return res.map(full);
		}
		/* the phrase was for this server; a relayed app has no use for it */
		req.headers_mut().remove(header::AUTHORIZATION);
	}
	shelf.hits.fetch_add(1, Relaxed);
	let Some(origin) = origin else {
		return status(StatusCode::SERVICE_UNAVAILABLE).map(full);
	};
	match &*origin {
		Origin::Site(site) => respond(site, &req).map(full),
		Origin::Proxy(proxy) => proxy::forward(proxy, req).await,
	}
}

async fn handle(shelf: Arc<Shelf>, stream: Stream) {
	let known = Arc::new(AtomicU64::new(0));
	let service = service_fn(move |req: Request<Incoming>| {
		let (shelf, known) = (shelf.clone(), known.clone());
		async move { Ok::<_, Infallible>(answer(&shelf, req, &known).await) }
	});
	/* no Date header: the server clock can be used to fingerprint the host */
	let conn = http1::Builder::new()
		.timer(TokioTimer::new())
		.header_read_timeout(HEAD_TIMEOUT)
		.max_buf_size(MAX_HEAD)
		.auto_date_header(false)
		.serve_connection(TokioIo::new(stream), service);
	let _ = tokio::time::timeout(CONN_TIMEOUT, conn).await;
}

#[cfg(test)]
mod tests {
	use super::*;

	const HOST: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

	fn site() -> Site {
		let file = |path: &str, data: &str| File {
			path: path.into(),
			hash: *blake3::hash(data.as_bytes()).as_bytes(),
			data: data.as_bytes().to_vec(),
		};
		let files = vec![
			file("index.html", "<h1>home</h1>"),
			file("docs/index.html", "docs"),
			file("a b.txt", "spaced"),
			file("日本語.html", "nihongo"),
		];
		Site::new(HOST, files)
	}

	fn get(method: Method, path: &str, host: &str) -> Plain {
		let req = Request::builder()
			.method(method)
			.uri(path)
			.header("host", host);
		respond(&site(), &req.body(()).unwrap())
	}

	fn code(path: &str) -> StatusCode {
		get(Method::GET, path, HOST).status()
	}

	#[test]
	fn serves_known_paths() {
		for path in [
			"/",
			"/index.html",
			"/docs/",
			"/a%20b.txt",
			"/%E6%97%A5%E6%9C%AC%E8%AA%9E.html",
		] {
			assert_eq!(code(path), StatusCode::OK, "{path}");
		}
		assert_eq!(code("/?query=1"), StatusCode::OK);
	}

	#[test]
	fn nothing_outside_the_map() {
		let paths = [
			"/../etc/passwd",
			"/%2e%2e/%2e%2e/etc/passwd",
			"/..%2fetc%2fpasswd",
			"/docs/../../etc/passwd",
			"//etc/passwd",
			"/etc/passwd",
			"/index.html/",
			"/missing",
		];
		for path in paths {
			assert_eq!(code(path), StatusCode::NOT_FOUND, "{path}");
		}
		for path in ["/%00", "/a%zz", "/%", "/%ff"] {
			assert_eq!(code(path), StatusCode::BAD_REQUEST, "{path}");
		}
	}

	#[test]
	fn foreign_host_refused() {
		for host in ["localhost", "127.0.0.1", "evil.example", ""] {
			let res = get(Method::GET, "/", host);
			assert_eq!(res.status(), StatusCode::MISDIRECTED_REQUEST, "{host}");
		}
		let with_port = format!("{HOST}:80");
		assert_eq!(get(Method::GET, "/", &with_port).status(), StatusCode::OK);
		let req = Request::builder().uri("/").body(()).unwrap();
		assert_eq!(
			respond(&site(), &req).status(),
			StatusCode::MISDIRECTED_REQUEST
		);
	}

	#[test]
	fn only_reads_allowed() {
		for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
			let res = get(method, "/", HOST);
			assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
		}
		let res = get(Method::HEAD, "/", HOST);
		assert_eq!(res.status(), StatusCode::OK);
		assert_eq!(res.headers()[header::CONTENT_LENGTH], "13");
	}

	#[test]
	fn hardening_headers_everywhere() {
		for path in ["/", "/missing", "/%00"] {
			let res = get(Method::GET, path, HOST);
			for (name, _) in HEADERS {
				assert!(res.headers().contains_key(name), "{path} lacks {name}");
			}
			assert!(!res.headers().contains_key(header::SERVER));
			assert!(!res.headers().contains_key(header::LAST_MODIFIED));
		}
	}

	#[test]
	fn etag_revalidates() {
		let first = get(Method::GET, "/", HOST);
		let etag = first.headers()[header::ETAG].clone();
		let req = Request::builder()
			.uri("/")
			.header("host", HOST)
			.header("if-none-match", etag);
		let res = respond(&site(), &req.body(()).unwrap());
		assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
	}

	#[test]
	fn directory_redirects() {
		let res = get(Method::GET, "/docs", HOST);
		assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
		assert_eq!(res.headers()[header::LOCATION], "/docs/");
	}

	type Sender = hyper::client::conn::http1::SendRequest<http_body_util::Empty<Bytes>>;

	async fn dial(addr: &str) -> Sender {
		let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
		let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
			.await
			.unwrap();
		tokio::spawn(conn);
		sender
	}

	/* One request on an open connection, with the phrase if one is given. */
	async fn ask(sender: &mut Sender, host: &str, phrase: Option<&str>) -> (StatusCode, Bytes) {
		let mut req = Request::builder().uri("/").header("host", host);
		if let Some(phrase) = phrase {
			let blob = enc::b64(format!(":{phrase}").as_bytes());
			req = req.header("authorization", format!("Basic {blob}"));
		}
		let res = sender
			.send_request(req.body(http_body_util::Empty::new()).unwrap())
			.await
			.unwrap();
		let status = res.status();
		(status, res.into_body().collect().await.unwrap().to_bytes())
	}

	async fn fetch(addr: &str) -> (StatusCode, Bytes) {
		ask(&mut dial(addr).await, HOST, None).await
	}

	#[tokio::test]
	async fn gate_asks_once_per_connection() {
		let listener = Listener::bind(std::path::Path::new("unused"), true)
			.await
			.unwrap();
		let addr = listener.target().unwrap();
		let shelf = Arc::new(Shelf::default());
		tokio::spawn(run(shelf.clone(), listener));
		shelf.set(Origin::Site(site()));
		shelf.set_gate(Some("river and mountain"));

		let mut conn = dial(&addr).await;
		assert_eq!(ask(&mut conn, HOST, None).await.0, StatusCode::UNAUTHORIZED);
		let wrong = ask(&mut conn, HOST, Some("river")).await;
		assert_eq!(
			wrong,
			(StatusCode::UNAUTHORIZED, "401 Unauthorized\n".into())
		);
		assert_eq!(shelf.hits(), 0);
		let right = ask(&mut conn, HOST, Some("river and mountain")).await;
		assert_eq!(right, (StatusCode::OK, Bytes::from("<h1>home</h1>")));
		/* the same connection is not asked twice */
		assert_eq!(ask(&mut conn, HOST, None).await.0, StatusCode::OK);
		assert_eq!(shelf.hits(), 2);
		/* another connection is, and so is this one after the phrase changes */
		assert_eq!(fetch(&addr).await.0, StatusCode::UNAUTHORIZED);
		shelf.set_gate(Some("a new phrase"));
		assert_eq!(ask(&mut conn, HOST, None).await.0, StatusCode::UNAUTHORIZED);
		/* a foreign name gets no chance to guess */
		let foreign = ask(&mut conn, "localhost", Some("a new phrase")).await;
		assert_eq!(foreign.0, StatusCode::MISDIRECTED_REQUEST);
		shelf.set_gate(None);
		assert_eq!(fetch(&addr).await.0, StatusCode::OK);
	}

	#[tokio::test]
	async fn shelf_swaps_between_requests() {
		let page = |text: &str| File {
			path: "index.html".into(),
			hash: *blake3::hash(text.as_bytes()).as_bytes(),
			data: text.as_bytes().to_vec(),
		};
		let listener = Listener::bind(std::path::Path::new("unused"), true)
			.await
			.unwrap();
		let addr = listener.target().unwrap();
		let shelf = Arc::new(Shelf::default());
		tokio::spawn(run(shelf.clone(), listener));

		shelf.set(Origin::Site(Site::new(HOST, vec![page("one")])));
		assert_eq!(fetch(&addr).await, (StatusCode::OK, Bytes::from("one")));
		shelf.set(Origin::Site(Site::new(HOST, vec![page("two")])));
		assert_eq!(fetch(&addr).await, (StatusCode::OK, Bytes::from("two")));
		shelf.clear();
		assert_eq!(fetch(&addr).await.0, StatusCode::SERVICE_UNAVAILABLE);
		assert_eq!(shelf.hits(), 3);
	}

	#[test]
	fn mime_types() {
		assert_eq!(mime("a/b.HTML"), "text/html; charset=utf-8");
		assert_eq!(mime("x.tar.gz"), "application/octet-stream");
		assert_eq!(mime("noext"), "application/octet-stream");
	}
}
