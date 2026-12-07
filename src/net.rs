use std::{io, net::Ipv4Addr, path::Path};

use tokio::{
	io::{AsyncRead, AsyncWrite},
	net::TcpListener,
};

use crate::{Error, Result};

/* sockaddr_un holds 104 bytes on macOS, 108 on Linux */
const MAX_SOCK_PATH: usize = 100;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

pub type Stream = Box<dyn Io>;

/* Windows has no unix sockets that tor can use, so it always gets loopback TCP. */
pub fn use_tcp(asked: bool) -> bool {
	asked || cfg!(not(unix))
}

/* tor's port options and control protocol are line formats without reliable quoting */
pub fn sock_path(path: &Path) -> Result<&str> {
	let s = path
		.to_str()
		.ok_or_else(|| Error::Tor("home path is not UTF-8".into()))?;
	let odd = |c: char| c.is_whitespace() || c.is_control() || "\"'\\#,".contains(c);
	if !path.is_absolute() || s.chars().any(odd) {
		let msg = format!("home path {s:?} has spaces or quotes; move it or use --tcp");
		return Err(Error::Tor(msg));
	}
	if s.len() > MAX_SOCK_PATH {
		let msg = format!("home path {s:?} is too long for a unix socket; move it or use --tcp");
		return Err(Error::Tor(msg));
	}
	Ok(s)
}

/* The web server's end of the link from tor: a private unix socket or a loopback port. */
pub enum Listener {
	Tcp(TcpListener),
	#[cfg(unix)]
	Unix(tokio::net::UnixListener, std::path::PathBuf),
}

impl Listener {
	pub async fn bind(run: &Path, tcp: bool) -> Result<Listener> {
		if use_tcp(tcp) {
			/* port 0: the system picks a free one, so nothing about it is predictable */
			let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
			return Ok(Listener::Tcp(listener));
		}
		bind_unix(&run.join("web.sock"))
	}

	/* Where tor should send visitors, in the syntax of ADD_ONION's port target. */
	pub fn target(&self) -> Result<String> {
		match self {
			Listener::Tcp(listener) => Ok(listener.local_addr()?.to_string()),
			#[cfg(unix)]
			Listener::Unix(_, path) => Ok(format!("unix:{}", sock_path(path)?)),
		}
	}

	pub async fn accept(&self) -> io::Result<Stream> {
		match self {
			Listener::Tcp(listener) => Ok(Box::new(listener.accept().await?.0)),
			#[cfg(unix)]
			Listener::Unix(listener, _) => Ok(Box::new(listener.accept().await?.0)),
		}
	}
}

impl Drop for Listener {
	fn drop(&mut self) {
		#[cfg(unix)]
		if let Listener::Unix(_, path) = self {
			let _ = std::fs::remove_file(path);
		}
	}
}

#[cfg(unix)]
fn bind_unix(sock: &Path) -> Result<Listener> {
	use std::os::unix::fs::PermissionsExt;
	sock_path(sock)?;
	let _ = std::fs::remove_file(sock);
	let listener = tokio::net::UnixListener::bind(sock)?;
	/* the directory is already private; this covers a home on a lax filesystem */
	std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
	Ok(Listener::Unix(listener, sock.to_path_buf()))
}

#[cfg(not(unix))]
fn bind_unix(_: &Path) -> Result<Listener> {
	Err(Error::bad("unix sockets are not available on this system"))
}

#[cfg(unix)]
pub async fn dial_unix(sock: &Path) -> Option<Stream> {
	let stream = tokio::net::UnixStream::connect(sock).await.ok()?;
	Some(Box::new(stream))
}

#[cfg(not(unix))]
pub async fn dial_unix(_: &Path) -> Option<Stream> {
	None
}

#[cfg(test)]
mod tests {
	use std::path::PathBuf;

	use super::*;

	#[test]
	fn sock_path_rules() {
		let root = if cfg!(windows) { "C:/" } else { "/" };
		let at = |rest: &str| PathBuf::from(format!("{root}{rest}"));
		assert!(sock_path(&at("home/alice/.hermes/run/web.sock")).is_ok());
		assert!(sock_path(&at("home/日本語/run/web.sock")).is_ok());
		for bad in ["has space/run", "quo\"te", "new\nline", "a#b", "a,b"] {
			assert!(sock_path(&at(bad)).is_err(), "{bad}");
		}
		assert!(sock_path(Path::new("relative/run")).is_err());
		assert!(sock_path(&at(&"a".repeat(MAX_SOCK_PATH))).is_err());
	}

	#[tokio::test]
	async fn tcp_listener_is_loopback_only() {
		let listener = Listener::bind(Path::new("unused"), true).await.unwrap();
		let target = listener.target().unwrap();
		assert!(target.starts_with("127.0.0.1:"), "{target}");
		assert!(!target.ends_with(":0"));
	}
}
