use std::{
	io,
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	time::Duration,
};

use http_body_util::{BodyExt, Limited};
use hyper::{
	HeaderMap, Method, Request, Response, StatusCode, Version,
	body::Incoming,
	client::conn::http1,
	header::{self, HeaderName, HeaderValue},
};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, time::timeout};

use crate::{
	Error, Result,
	serve::{self, Reply},
};

const MAX_BODY: usize = 32 << 20;
const CONNECT_WAIT: Duration = Duration::from_secs(5);
const REPLY_WAIT: Duration = Duration::from_secs(120);

/* RFC 9110 §7.6.1: these describe one connection and must not be passed along */
const HOP: [&str; 8] = [
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
];

/* a visitor must not be able to fake where a request came from */
const FROM_CLIENT: [&str; 7] = [
	"host",
	"forwarded",
	"via",
	"x-forwarded-for",
	"x-forwarded-host",
	"x-forwarded-proto",
	"x-real-ip",
];

/*
 * Headers that name the software or clock of the machine, or point off the onion.
 * Last-Modified and ETag go too: both usually encode file times, which show when the
 * author works. The price is that browsers cannot revalidate their cache.
 */
const FROM_APP: [&str; 13] = [
	"last-modified",
	"etag",
	"expires",
	"server",
	"date",
	"via",
	"x-powered-by",
	"x-aspnet-version",
	"x-aspnetmvc-version",
	"x-runtime",
	"x-served-by",
	"alt-svc",
	"strict-transport-security",
];

/* status pages that have unmasked onion services before */
const DENIED: [&str; 2] = ["server-status", "server-info"];

/* Where the relayed app listens. Only this computer is ever accepted. */
#[derive(Debug, Clone, PartialEq)]
pub struct Upstream {
	addrs: Vec<SocketAddr>,
	authority: String,
}

impl Upstream {
	pub fn parse(s: &str) -> Result<Upstream> {
		let s = s.trim();
		let (host, port) = s.rsplit_once(':').unwrap_or(("localhost", s));
		let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(|| {
			Error::bad(format!(
				"{s:?} is not a local address like 3000 or 127.0.0.1:3000"
			))
		})?;
		let (v4, v6) = (Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into());
		let ips = match host {
			/* node binds `localhost` to either family depending on its version */
			"localhost" => vec![v4, v6],
			"127.0.0.1" => vec![v4],
			"[::1]" => vec![v6],
			_ => {
				return Err(Error::bad(
					"only an app on this computer (localhost) can be relayed",
				));
			}
		};
		let addrs = ips
			.into_iter()
			.map(|ip| SocketAddr::new(ip, port))
			.collect();
		Ok(Upstream {
			addrs,
			authority: format!("{host}:{port}"),
		})
	}

	pub fn authority(&self) -> &str {
		&self.authority
	}

	pub async fn connect(&self) -> io::Result<TcpStream> {
		let mut last = io::Error::other("no address to try");
		for addr in &self.addrs {
			match timeout(CONNECT_WAIT, TcpStream::connect(addr)).await {
				Ok(Ok(stream)) => return Ok(stream),
				Ok(Err(e)) => last = e,
				Err(_) => last = io::ErrorKind::TimedOut.into(),
			}
		}
		Err(last)
	}
}

pub struct Proxy {
	host: String,
	up: Upstream,
}

impl Proxy {
	pub fn new(host: &str, up: Upstream) -> Proxy {
		Proxy {
			host: host.to_ascii_lowercase(),
			up,
		}
	}

	pub(crate) fn host(&self) -> &str {
		&self.host
	}
}

fn hidden(path: &str) -> bool {
	let part = |p: &str| (p.starts_with('.') && p != ".well-known") || DENIED.contains(&p);
	path.split('/').any(part)
}

fn refusal<B>(p: &Proxy, req: &Request<B>) -> Option<StatusCode> {
	if !serve::host_is(req, &p.host) {
		return Some(StatusCode::MISDIRECTED_REQUEST);
	}
	if matches!(*req.method(), Method::CONNECT | Method::TRACE) {
		return Some(StatusCode::METHOD_NOT_ALLOWED);
	}
	/* dotfiles such as /.env and /.git are the usual accidental leak of a web app */
	match serve::decode(req.uri().path()) {
		None => return Some(StatusCode::BAD_REQUEST),
		Some(path) if hidden(&path) => return Some(StatusCode::NOT_FOUND),
		Some(_) => {}
	}
	if req.headers().contains_key(header::UPGRADE) {
		return Some(StatusCode::NOT_IMPLEMENTED);
	}
	let length = req
		.headers()
		.get(header::CONTENT_LENGTH)
		.and_then(|v| v.to_str().ok());
	if length
		.and_then(|v| v.parse::<usize>().ok())
		.is_some_and(|n| n > MAX_BODY)
	{
		return Some(StatusCode::PAYLOAD_TOO_LARGE);
	}
	None
}

pub async fn forward(p: &Proxy, req: Request<Incoming>) -> Reply {
	if let Some(code) = refusal(p, &req) {
		return serve::status(code).map(serve::full);
	}
	match relay(p, req).await {
		Ok(res) => clean(p, res),
		/* the reason stays here: error text from the app could describe this machine */
		Err(_) => serve::status(StatusCode::BAD_GATEWAY).map(serve::full),
	}
}

fn outbound(p: &Proxy, from: &HeaderMap) -> HeaderMap {
	let mut headers = HeaderMap::new();
	for (name, value) in from {
		let name_str = name.as_str();
		if !HOP.contains(&name_str) && !FROM_CLIENT.contains(&name_str) {
			headers.append(name.clone(), value.clone());
		}
	}
	let set = |h: &mut HeaderMap, name: &'static str, value: &str| {
		if let Ok(value) = HeaderValue::from_str(value) {
			h.insert(HeaderName::from_static(name), value);
		}
	};
	set(&mut headers, "host", &p.up.authority);
	set(&mut headers, "x-forwarded-host", &p.host);
	set(&mut headers, "x-forwarded-proto", "http");
	headers
}

async fn relay(p: &Proxy, req: Request<Incoming>) -> io::Result<Response<Incoming>> {
	let (parts, body) = req.into_parts();
	let target = parts.uri.path_and_query().map_or("/", |t| t.as_str());
	let mut out = Request::builder()
		.method(parts.method)
		.uri(target)
		.body(Limited::new(body, MAX_BODY))
		.map_err(io::Error::other)?;
	*out.headers_mut() = outbound(p, &parts.headers);

	let stream = p.up.connect().await?;
	let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
		.await
		.map_err(io::Error::other)?;
	tokio::spawn(conn);
	let sent = timeout(REPLY_WAIT, sender.send_request(out)).await;
	sent.map_err(|_| io::ErrorKind::TimedOut)?
		.map_err(io::Error::other)
}

/* A redirect to the app's own local address would send the visitor to their own machine. */
fn relocate(p: &Proxy, value: &HeaderValue) -> Option<HeaderValue> {
	let url = value.to_str().ok()?;
	let port = p.up.authority.rsplit(':').next()?;
	let local = ["localhost", "127.0.0.1", "[::1]"];
	let rest = local
		.iter()
		.find_map(|h| url.strip_prefix(&format!("http://{h}:{port}")))?;
	/* anything else after the port means a longer port number, so another server */
	match rest.chars().next() {
		None => Some(HeaderValue::from_static("/")),
		Some('/') => HeaderValue::from_str(rest).ok(),
		Some(_) => None,
	}
}

fn clean(p: &Proxy, res: Response<Incoming>) -> Reply {
	let (mut parts, body) = res.into_parts();
	/* otherwise the reply would show which HTTP version the app speaks */
	parts.version = Version::HTTP_11;
	for name in HOP.iter().chain(&FROM_APP) {
		parts.headers.remove(*name);
	}
	if let Some(fixed) = parts
		.headers
		.get(header::LOCATION)
		.and_then(|v| relocate(p, v))
	{
		parts.headers.insert(header::LOCATION, fixed);
	}
	for (name, value) in serve::HEADERS {
		let (name, value) = (
			HeaderName::from_static(name),
			HeaderValue::from_static(value),
		);
		/* appended, not replaced: browsers obey every policy, so the app's still counts */
		if name == header::CONTENT_SECURITY_POLICY {
			parts.headers.append(name, value);
		} else {
			parts.headers.insert(name, value);
		}
	}
	Response::from_parts(parts, body.boxed())
}

#[cfg(test)]
mod tests {
	use super::*;

	const HOST: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

	fn proxy() -> Proxy {
		Proxy::new(HOST, Upstream::parse("127.0.0.1:3000").unwrap())
	}

	fn refused(method: Method, path: &str, extra: (&str, &str)) -> Option<StatusCode> {
		let req = Request::builder()
			.method(method)
			.uri(path)
			.header("host", HOST);
		refusal(&proxy(), &req.header(extra.0, extra.1).body(()).unwrap())
	}

	#[test]
	fn upstream_must_be_local() {
		for good in [
			"3000",
			"localhost:3000",
			"127.0.0.1:8080",
			"[::1]:5173",
			" 4321 ",
		] {
			Upstream::parse(good).unwrap();
		}
		assert_eq!(
			Upstream::parse("3000").unwrap().authority(),
			"localhost:3000"
		);
		let bad = [
			"",
			"0",
			"70000",
			"example.com:80",
			"192.168.1.5:3000",
			"0.0.0.0:3000",
			"10.0.0.1:80",
			"localhost",
			"http://localhost:3000",
		];
		for s in bad {
			assert!(Upstream::parse(s).is_err(), "{s:?}");
		}
	}

	#[test]
	fn refusals() {
		let none = ("accept", "*/*");
		assert_eq!(refused(Method::GET, "/", none), None);
		assert_eq!(refused(Method::POST, "/api/items", none), None);
		assert_eq!(
			refused(Method::GET, "/.well-known/security.txt", none),
			None
		);
		for path in [
			"/.env",
			"/.git/config",
			"/a/.htpasswd",
			"/%2eenv",
			"/server-status",
		] {
			assert_eq!(
				refused(Method::GET, path, none),
				Some(StatusCode::NOT_FOUND),
				"{path}"
			);
		}
	}

	#[test]
	fn refusals_by_method_and_size() {
		let none = ("accept", "*/*");
		assert_eq!(
			refused(Method::TRACE, "/", none),
			Some(StatusCode::METHOD_NOT_ALLOWED)
		);
		assert_eq!(
			refused(Method::GET, "/%zz", none),
			Some(StatusCode::BAD_REQUEST)
		);
		let ws = ("upgrade", "websocket");
		assert_eq!(
			refused(Method::GET, "/", ws),
			Some(StatusCode::NOT_IMPLEMENTED)
		);
		let big = ("content-length", "999999999999");
		assert_eq!(
			refused(Method::POST, "/", big),
			Some(StatusCode::PAYLOAD_TOO_LARGE)
		);
		let req = Request::builder()
			.uri("/")
			.header("host", "localhost:3000")
			.body(())
			.unwrap();
		assert_eq!(
			refusal(&proxy(), &req),
			Some(StatusCode::MISDIRECTED_REQUEST)
		);
	}

	#[test]
	fn outbound_headers() {
		let mut from = HeaderMap::new();
		for (k, v) in [
			("host", HOST),
			("cookie", "a=1"),
			("x-forwarded-for", "1.2.3.4"),
			("x-real-ip", "1.2.3.4"),
			("forwarded", "for=1.2.3.4"),
			("connection", "keep-alive"),
			("te", "trailers"),
		] {
			from.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
		}
		let out = outbound(&proxy(), &from);
		assert_eq!(out["host"], "127.0.0.1:3000");
		assert_eq!(out["x-forwarded-host"], HOST);
		assert_eq!(out["cookie"], "a=1");
		for gone in [
			"x-forwarded-for",
			"x-real-ip",
			"forwarded",
			"connection",
			"te",
		] {
			assert!(!out.contains_key(gone), "{gone}");
		}
	}

	/* a stand-in app: echoes the request head and sends headers a real app might */
	async fn fake_app() -> u16 {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let port = listener.local_addr().unwrap().port();
		tokio::spawn(async move {
			loop {
				let (mut conn, _) = listener.accept().await.unwrap();
				let mut head = vec![0u8; 4096];
				let n = conn.read(&mut head).await.unwrap();
				let head = String::from_utf8_lossy(&head[..n]).into_owned();
				let (line, extra) = match head.starts_with("GET /go ") {
					true => (
						"302 Found",
						format!("Location: http://127.0.0.1:{port}/next\r\n"),
					),
					false => ("200 OK", String::new()),
				};
				let reply = format!(
					"HTTP/1.0 {line}\r\nServer: leaky/1.0\r\nX-Powered-By: Express\r\n\
					 ETag: \"5f-1a2b\"\r\n\
					 Date: Sat, 05 Dec 2026 10:00:00 GMT\r\nAlt-Svc: h3=\":443\"\r\n\
					 Content-Security-Policy: script-src 'self'\r\nSet-Cookie: sid=1\r\n\
					 {extra}Content-Length: {}\r\nConnection: close\r\n\r\n{head}",
					head.len()
				);
				conn.write_all(reply.as_bytes()).await.unwrap();
			}
		});
		port
	}

	async fn through_proxy(port: u16, path: &str) -> (hyper::http::response::Parts, String) {
		use http_body_util::Empty;
		let unused = std::path::Path::new("unused");
		let listener = crate::net::Listener::bind(unused, true).await.unwrap();
		let addr = listener.target().unwrap();
		let up = Upstream::parse(&format!("127.0.0.1:{port}")).unwrap();
		let shelf = std::sync::Arc::new(serve::Shelf::default());
		shelf.set(serve::Origin::Proxy(Proxy::new(HOST, up)));
		tokio::spawn(serve::run(shelf.clone(), listener));

		let stream = TcpStream::connect(addr).await.unwrap();
		let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
		tokio::spawn(conn);
		let req = Request::builder()
			.uri(path)
			.header("host", HOST)
			.header("x-forwarded-for", "6.6.6.6")
			.header("cookie", "sid=1")
			.body(Empty::<bytes::Bytes>::new())
			.unwrap();
		let (parts, body) = sender.send_request(req).await.unwrap().into_parts();
		let body = body.collect().await.unwrap().to_bytes();
		(parts, String::from_utf8_lossy(&body).into_owned())
	}

	#[tokio::test]
	async fn relays_and_scrubs() {
		let port = fake_app().await;
		let (parts, seen) = through_proxy(port, "/page?x=1").await;
		assert_eq!(parts.status, StatusCode::OK);
		assert_eq!(parts.version, Version::HTTP_11);
		for gone in ["server", "x-powered-by", "date", "alt-svc", "etag"] {
			assert!(!parts.headers.contains_key(gone), "{gone} leaked");
		}
		assert_eq!(parts.headers["set-cookie"], "sid=1");
		assert_eq!(parts.headers["referrer-policy"], "no-referrer");
		let policies: Vec<_> = parts
			.headers
			.get_all("content-security-policy")
			.iter()
			.collect();
		assert_eq!(policies.len(), 2);

		let seen = seen.to_ascii_lowercase();
		assert!(seen.starts_with("get /page?x=1 http/1.1"), "{seen}");
		assert!(seen.contains(&format!("host: 127.0.0.1:{port}")), "{seen}");
		assert!(
			seen.contains(&format!("x-forwarded-host: {HOST}")),
			"{seen}"
		);
		assert!(seen.contains("cookie: sid=1"), "{seen}");
		assert!(!seen.contains("6.6.6.6"), "{seen}");
	}

	#[tokio::test]
	async fn local_redirect_is_rewritten() {
		let port = fake_app().await;
		let (parts, _) = through_proxy(port, "/go").await;
		assert_eq!(parts.status, StatusCode::FOUND);
		assert_eq!(parts.headers["location"], "/next");
	}

	#[tokio::test]
	async fn dead_app_is_a_plain_502() {
		let port = fake_app().await;
		let (parts, body) = through_proxy(port, "/.env").await;
		assert_eq!(
			(parts.status, body.as_str()),
			(StatusCode::NOT_FOUND, "404 Not Found\n")
		);

		let free = std::net::TcpListener::bind("127.0.0.1:0")
			.unwrap()
			.local_addr()
			.unwrap()
			.port();
		let (parts, body) = through_proxy(free, "/").await;
		assert_eq!(
			(parts.status, body.as_str()),
			(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n")
		);
		assert!(parts.headers.contains_key("content-security-policy"));
	}

	#[test]
	fn redirects_come_home() {
		let fix = |url: &'static str| relocate(&proxy(), &HeaderValue::from_static(url));
		assert_eq!(
			fix("http://127.0.0.1:3000/login?next=1").unwrap(),
			"/login?next=1"
		);
		assert_eq!(fix("http://localhost:3000").unwrap(), "/");
		assert_eq!(fix("/relative"), None);
		assert_eq!(fix("http://localhost:9999/other"), None);
		assert_eq!(fix("http://localhost:30001/other"), None);
		assert_eq!(fix("https://example.com/"), None);
	}
}
