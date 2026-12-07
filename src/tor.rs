use std::{
	env,
	ffi::OsString,
	fs,
	net::SocketAddr,
	path::{Path, PathBuf},
	process::{ExitStatus, Stdio},
	time::Duration,
};

use tokio::{
	io::{AsyncBufReadExt, AsyncWriteExt, BufStream},
	net::TcpStream,
	process::{Child, Command},
};
use zeroize::Zeroizing;

use crate::{
	Error, Result, access, enc, home,
	net::{self, Stream},
	onion::Key,
};

const POLL: Duration = Duration::from_millis(100);
const START_POLLS: u32 = 200;
const HALT_WAIT: Duration = Duration::from_secs(5);

/* apps started from a desktop launcher get a short PATH that misses these */
const UNIX_DIRS: [&str; 5] = [
	"/opt/homebrew/bin",
	"/usr/local/bin",
	"/usr/bin",
	"/usr/sbin",
	"/opt/local/bin",
];

/*
 * The tor an installed app brings with it: in a `tor` folder beside the program on
 * Windows, in the bundle's Resources on macOS. It is the copy whose signature the
 * release checked, so it comes before anything on PATH.
 */
fn bundled_dirs() -> Vec<PathBuf> {
	let Some(dir) = env::current_exe()
		.ok()
		.and_then(|exe| exe.parent().map(Path::to_path_buf))
	else {
		return Vec::new();
	};
	vec![dir.join("tor"), dir.join("../Resources/tor")]
}

/* Where else tor may be after PATH. Windows has no usual place, so Tor Browser's copy. */
fn usual_dirs() -> Vec<PathBuf> {
	if cfg!(unix) {
		return UNIX_DIRS.iter().map(PathBuf::from).collect();
	}
	let mut dirs = Vec::new();
	if let Some(dir) = env::current_exe().ok().as_deref().and_then(Path::parent) {
		dirs.push(dir.to_path_buf());
	}
	if let Some(profile) = env::var_os("USERPROFILE") {
		let browser = Path::new("Tor Browser")
			.join("Browser")
			.join("TorBrowser")
			.join("Tor");
		for desktop in ["Desktop", "OneDrive\\Desktop"] {
			dirs.push(Path::new(&profile).join(desktop).join(&browser));
		}
	}
	dirs
}

/* Finds a tor binary: the caller's choice if given, else the bundled one, PATH, the usual places. */
pub fn locate(choice: Option<&Path>) -> Option<PathBuf> {
	if let Some(path) = choice.filter(|p| p.components().count() > 1) {
		return path.is_file().then(|| path.to_path_buf());
	}
	let mut name = choice.unwrap_or(Path::new("tor")).to_path_buf();
	if name.extension().is_none() {
		name.set_extension(env::consts::EXE_EXTENSION);
	}
	let path = env::var_os("PATH").unwrap_or_default();
	let mut dirs = bundled_dirs()
		.into_iter()
		.chain(env::split_paths(&path).filter(|dir| dir.is_absolute()))
		.chain(usual_dirs());
	dirs.find_map(|dir| Some(dir.join(&name)).filter(|p| p.is_file()))
}

pub struct Tor {
	child: Child,
	ctl: BufStream<Stream>,
	uploads: u32,
}

fn fail(msg: impl Into<String>) -> Error {
	Error::Tor(msg.into())
}

/*
 * Every option goes on the command line: each is one argument there, so a folder name
 * with spaces needs no quoting rules. The two torrc files stay empty and only keep
 * tor from reading a system-wide one.
 */
fn args(run: &Path, tcp: bool) -> Result<Vec<OsString>> {
	let control = match net::use_tcp(tcp) {
		true => "127.0.0.1:auto".to_string(),
		false => format!("unix:{}", net::sock_path(&run.join("control.sock"))?),
	};
	let file = |name: &str| run.join(name).into_os_string();
	let opts: [(&str, OsString); 11] = [
		("-f", file("torrc")),
		("--defaults-torrc", file("torrc-defaults")),
		("--DataDirectory", file("tor")),
		/* this tor only serves, it never browses for anyone */
		("--SocksPort", "0".into()),
		("--ControlPort", control.into()),
		("--ControlPortWriteToFile", file("control.port")),
		("--CookieAuthentication", "1".into()),
		("--CookieAuthFile", file("cookie")),
		("--AvoidDiskWrites", "1".into()),
		("--Log", "notice stdout".into()),
		(
			"--__OwningControllerProcess",
			std::process::id().to_string().into(),
		),
	];
	Ok(opts
		.into_iter()
		.flat_map(|(key, value)| [key.into(), value])
		.collect())
}

fn spawn(bin: &Path, run: &Path, tcp: bool) -> Result<Child> {
	/* a fresh log each start: old logs are history nobody needs to keep */
	let log = home::create_private(&run.join("tor.log"))?;
	let mut cmd = Command::new(bin);
	cmd.args(args(run, tcp)?)
		.stdin(Stdio::null())
		.stdout(log.try_clone()?)
		.stderr(log)
		.kill_on_drop(true);
	/* Windows programs need parts of their environment just to open a socket */
	#[cfg(unix)]
	cmd.env_clear();
	#[cfg(windows)]
	cmd.creation_flags(crate::acl::NO_WINDOW);
	cmd.spawn()
		.map_err(|e| fail(format!("cannot start {}: {e}", bin.display())))
}

impl Tor {
	/* `run` must be a private directory; tor keeps its guard state under it. */
	pub async fn start(bin: &Path, run: &Path, tcp: bool) -> Result<Tor> {
		home::mkdir_inside(&run.join("tor"))?;
		for empty in ["torrc", "torrc-defaults"] {
			home::write_private(&run.join(empty), b"")?;
		}
		for stale in ["control.sock", "control.port", "cookie"] {
			let _ = fs::remove_file(run.join(stale));
		}
		let mut child = spawn(bin, run, tcp)?;
		let ctl = BufStream::new(connect(&mut child, run, tcp).await?);
		let mut tor = Tor {
			child,
			ctl,
			uploads: 0,
		};
		let cookie = Zeroizing::new(fs::read(run.join("cookie"))?);
		tor.cmd(&format!("AUTHENTICATE {}", enc::hex(&cookie)))
			.await?;
		/* tor exits when this connection closes, so it cannot outlive hermes */
		tor.cmd("TAKEOWNERSHIP").await?;
		Ok(tor)
	}

	async fn cmd(&mut self, line: &str) -> Result<Vec<String>> {
		self.ctl.write_all(line.as_bytes()).await?;
		self.ctl.write_all(b"\r\n").await?;
		self.ctl.flush().await?;
		let mut lines = Vec::new();
		loop {
			let mut buf = String::new();
			if self.ctl.read_line(&mut buf).await? == 0 {
				return Err(fail("control connection closed; see run/tor.log"));
			}
			let buf = buf.trim_end();
			/* "650" lines are events and can turn up in front of any reply */
			if let Some(event) = buf.strip_prefix("650") {
				self.uploads += u32::from(event.trim_start().starts_with("HS_DESC UPLOADED"));
				continue;
			}
			/* control-spec §2.3: "250-" continues a reply, "250 " ends it */
			if !buf.starts_with("250") || buf.len() < 4 {
				return Err(fail(buf));
			}
			lines.push(buf[4..].to_string());
			if buf.as_bytes()[3] == b' ' {
				return Ok(lines);
			}
		}
	}

	/*
	 * Hands the key to tor over the control connection. Tor keeps it in memory only, so
	 * the unencrypted key never reaches the disk, and the service ends with the
	 * connection. `target` is where the web server listens, from `Listener::target`.
	 *
	 * With `clients`, tor encrypts the descriptor to those x25519 keys and nobody else
	 * can find the service (control-spec ADD_ONION, ClientAuthV3; tor 0.4.6.3 or newer,
	 * older versions accept the keys and ignore them).
	 */
	pub async fn add_onion(&mut self, key: &Key, target: &str, clients: &[[u8; 32]]) -> Result<()> {
		let blob = Zeroizing::new(enc::b64(key.secret()));
		let flags = if clients.is_empty() { "" } else { ",V3Auth" };
		let mut line = Zeroizing::new(format!(
			"ADD_ONION ED25519-V3:{} Flags=DiscardPK{flags} Port=80,{target}",
			blob.as_str()
		));
		for client in clients {
			line.push_str(" ClientAuthV3=");
			line.push_str(&access::encode(client));
		}
		let reply = self.cmd(&line).await?;
		let id = reply.iter().find_map(|l| l.strip_prefix("ServiceID="));
		if id.map(|id| format!("{id}.onion")) != Some(key.address()) {
			return Err(fail(
				"tor reports a different address than the key should have",
			));
		}
		let taken = reply
			.iter()
			.filter(|l| l.starts_with("ClientAuthV3="))
			.count();
		if taken != clients.len() {
			return Err(fail(
				"tor did not take every invite; it may be too old for invite-only sites",
			));
		}
		Ok(())
	}

	/* Bootstrap progress in percent. */
	pub async fn bootstrap(&mut self) -> Result<u8> {
		let reply = self.cmd("GETINFO status/bootstrap-phase").await?;
		let phase = reply.first().map(String::as_str).unwrap_or("");
		phase
			.split_whitespace()
			.find_map(|word| word.strip_prefix("PROGRESS="))
			.and_then(|n| n.parse().ok())
			.ok_or_else(|| fail(format!("unexpected bootstrap status: {phase}")))
	}

	/* Asks tor to report when it hands the address's descriptor to a directory. */
	pub async fn watch_uploads(&mut self, on: bool) -> Result<()> {
		let line = if on { "SETEVENTS HS_DESC" } else { "SETEVENTS" };
		self.cmd(line).await.map(drop)
	}

	/*
	 * True once a directory has taken the descriptor: from then on visitors can find
	 * the address. Any command collects pending events, so this asks a cheap one.
	 */
	pub async fn announced(&mut self) -> Result<bool> {
		self.bootstrap().await?;
		Ok(self.uploads > 0)
	}

	pub async fn wait(&mut self) -> Result<ExitStatus> {
		Ok(self.child.wait().await?)
	}

	/* HALT lets tor save its guard list; changing guards often weakens anonymity. */
	pub async fn shutdown(mut self) {
		let _ = self.ctl.write_all(b"SIGNAL HALT\r\n").await;
		let _ = self.ctl.flush().await;
		if tokio::time::timeout(HALT_WAIT, self.child.wait())
			.await
			.is_err()
		{
			let _ = self.child.kill().await;
		}
	}
}

/* tor writes "PORT=127.0.0.1:NNNN" once the port it picked is open */
fn control_addr(text: &str) -> Option<SocketAddr> {
	let addr: SocketAddr = text.trim().strip_prefix("PORT=")?.parse().ok()?;
	addr.ip().is_loopback().then_some(addr)
}

async fn dial(run: &Path, tcp: bool) -> Option<Stream> {
	if !net::use_tcp(tcp) {
		return net::dial_unix(&run.join("control.sock")).await;
	}
	let addr = control_addr(&fs::read_to_string(run.join("control.port")).ok()?)?;
	Some(Box::new(TcpStream::connect(addr).await.ok()?))
}

async fn connect(child: &mut Child, run: &Path, tcp: bool) -> Result<Stream> {
	for _ in 0..START_POLLS {
		tokio::time::sleep(POLL).await;
		if let Some(status) = child.try_wait()? {
			return Err(fail(format!(
				"exited at startup ({status}); see run/tor.log"
			)));
		}
		if !run.join("cookie").exists() {
			continue;
		}
		if let Some(stream) = dial(run, tcp).await {
			return Ok(stream);
		}
	}
	Err(fail(
		"no control connection; is this a tor binary? see run/tor.log",
	))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn flat(run: &str, tcp: bool) -> String {
		let args = args(Path::new(run), tcp).unwrap();
		args.iter()
			.map(|a| a.to_string_lossy())
			.collect::<Vec<_>>()
			.join("|")
	}

	#[test]
	fn args_open_no_browsing_port() {
		for tcp in [false, true] {
			let line = flat("/x/run", tcp);
			assert!(line.contains("--SocksPort|0|"), "{line}");
			assert!(line.contains("--CookieAuthentication|1|"), "{line}");
			assert!(!line.contains(" file "), "{line}");
		}
	}

	#[cfg(unix)]
	#[test]
	fn args_by_transport() {
		assert!(flat("/x/run", false).contains("--ControlPort|unix:/x/run/control.sock|"));
		assert!(flat("/x/run", true).contains("--ControlPort|127.0.0.1:auto|"));
		assert!(args(Path::new("/has space/run"), false).is_err());
		let line = flat("/has space/run", true);
		assert!(
			line.contains("--DataDirectory|/has space/run/tor|"),
			"{line}"
		);
	}

	#[test]
	fn control_port_file() {
		assert_eq!(control_addr("PORT=127.0.0.1:9051\n").unwrap().port(), 9051);
		for bad in [
			"",
			"PORT=",
			"127.0.0.1:9051",
			"PORT=10.0.0.5:9051",
			"UNIX_PORT=/x/y",
		] {
			assert!(control_addr(bad).is_none(), "{bad}");
		}
	}

	#[cfg(unix)]
	#[test]
	fn locate_rules() {
		assert_eq!(
			locate(Some(Path::new("/bin/sh"))),
			Some(PathBuf::from("/bin/sh"))
		);
		assert_eq!(locate(Some(Path::new("/no/such/tor"))), None);
		assert!(locate(Some(Path::new("sh"))).is_some());
		assert_eq!(locate(Some(Path::new("no-such-binary-hermes"))), None);
	}
}
