/*
 * A stand-in for tor, for testing hermes where the real one cannot run or cannot reach
 * the network. It answers just enough of the control protocol for `hermes serve`, says
 * it is fully connected, and publishes nothing.
 *
 *     hermes serve --tor target/debug/examples/faketor
 */

use std::{
	env, fs,
	io::{BufRead, BufReader, Read, Write},
	net::TcpListener,
	process::exit,
	sync::atomic::{AtomicU32, Ordering::Relaxed},
};

use hermes::{enc, onion::Key};

const COOKIE: [u8; 32] = [7; 32];

fn b64_decode(text: &str) -> Option<Vec<u8>> {
	const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
	for c in text.bytes().filter(|c| *c != b'=') {
		acc = (acc << 6) | ALPHABET.iter().position(|a| *a == c)? as u32;
		bits += 6;
		if bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
		}
	}
	Some(out)
}

/* Echoes the client keys, as tor does when it has taken them. */
fn add_onion(line: &str) -> Option<String> {
	let mut words = line.split(' ').skip(1);
	let secret = b64_decode(words.next()?.strip_prefix("ED25519-V3:")?)?;
	let key = Key::from_secret(secret.as_slice().try_into().ok()?).ok()?;
	let clients: Vec<&str> = words
		.clone()
		.filter(|w| w.starts_with("ClientAuthV3="))
		.collect();
	println!(
		"[notice] faketor: would publish {} -> {} for {} invited client(s)",
		key.address(),
		words.find_map(|w| w.strip_prefix("Port="))?,
		clients.len()
	);
	let mut reply = format!(
		"250-ServiceID={}\r\n",
		key.address().trim_end_matches(".onion")
	);
	for client in clients {
		reply.push_str(&format!("250-{client}\r\n"));
	}
	Some(reply + "250 OK")
}

/* Bootstraps in a few steps, then reports one descriptor upload, as tor would. */
fn status() -> String {
	static ASKED: AtomicU32 = AtomicU32::new(0);
	let asked = ASKED.fetch_add(1, Relaxed);
	let pct = (asked * 25).min(100);
	let event = if asked == 6 {
		"650 HS_DESC UPLOADED x UNKNOWN y z\r\n"
	} else {
		""
	};
	format!("{event}250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={pct} TAG=x\r\n250 OK")
}

fn answer(line: &str) -> String {
	let auth = format!("AUTHENTICATE {}", enc::hex(&COOKIE));
	match line.split(' ').next().unwrap_or("") {
		"AUTHENTICATE" if line == auth => "250 OK".into(),
		"AUTHENTICATE" => "515 Bad authentication".into(),
		"TAKEOWNERSHIP" | "SETEVENTS" => "250 OK".into(),
		"ADD_ONION" => add_onion(line).unwrap_or_else(|| "512 Bad key".into()),
		"GETINFO" => status(),
		"SIGNAL" => exit(0),
		_ => "510 Unrecognized command".into(),
	}
}

fn serve(conn: impl Read + Write) {
	let mut conn = BufReader::new(conn);
	let mut line = String::new();
	while conn.read_line(&mut line).is_ok_and(|n| n > 0) {
		let reply = answer(line.trim_end());
		conn.get_mut()
			.write_all(format!("{reply}\r\n").as_bytes())
			.unwrap();
		line.clear();
	}
}

fn main() {
	let args: Vec<String> = env::args().collect();
	let opt = |name: &str| {
		let at = args.iter().position(|a| a == name).expect(name);
		args[at + 1].clone()
	};
	fs::write(opt("--CookieAuthFile"), COOKIE).unwrap();
	println!("[notice] faketor: data in {}", opt("--DataDirectory"));
	#[cfg(unix)]
	if let Some(sock) = opt("--ControlPort").strip_prefix("unix:") {
		let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
		return serve(listener.accept().unwrap().0);
	}
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let port = format!("PORT={}\n", listener.local_addr().unwrap());
	fs::write(opt("--ControlPortWriteToFile"), port).unwrap();
	serve(listener.accept().unwrap().0);
}
