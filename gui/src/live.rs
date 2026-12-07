use std::{
	fs,
	path::PathBuf,
	sync::{Arc, Mutex, atomic::Ordering::Relaxed},
};

use hermes::{
	access::{self, Access},
	app::{self, Event, Publish},
	enc,
	home::Home,
	keyring,
	onion::Key,
	proxy::Upstream,
	settings::Settings,
	stage, tor,
};
use qrcode::{Color, QrCode};
use serde::Serialize;
use tauri::{State, async_runtime};
use tokio::sync::oneshot;

use crate::{Activity, Entry, Reply, Shared, Stop, access as guests, lock, note, now_ms, say};

const LOG_TAIL: usize = 24_000;

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
	#[default]
	Stopped,
	Connecting,
	/* tor is connected and is handing the address to the network's directories */
	Announcing,
	Online,
}

#[derive(Clone, Default, Serialize)]
pub struct Live {
	phase: Phase,
	percent: u8,
	mirror: Option<String>,
	error: Option<String>,
	since: Option<u64>,
	/* which set of invites this publication was started with */
	tag: Option<String>,
}

#[derive(Serialize)]
pub struct Bundle {
	seq: u64,
	files: usize,
}

#[derive(Serialize)]
pub struct Overview {
	has_keys: bool,
	unlocked: bool,
	address: Option<String>,
	signer: Option<String>,
	bundle: Option<Bundle>,
	tor: bool,
	/* only while unlocked: the list is sealed with the keys */
	access: Option<guests::View>,
	settings: Settings,
	home: String,
	os: &'static str,
	version: &'static str,
}

#[derive(Serialize)]
pub struct Pulse {
	tries: u64,
	live: Live,
	hits: u64,
	/* changes whenever the activity list does */
	events: u64,
}

#[derive(Serialize)]
pub struct Qr {
	size: usize,
	cells: String,
}

pub fn running(s: &Shared) -> bool {
	busy(&s.live)
}

pub fn busy(live: &Mutex<Live>) -> bool {
	lock(live).phase != Phase::Stopped
}

#[tauri::command]
pub fn overview(s: State<Shared>) -> Reply<Overview> {
	let settings = Settings::load(&s.home).map_err(say)?;
	/* after the duress passphrase the window goes on showing a locked home */
	let decoy = lock(&s.decoy).as_ref().map(|d| d.address.clone());
	let signer = s.home.signer().ok().filter(|_| decoy.is_none());
	let bundle = signer.and_then(|k| stage::read_manifest(&s.home.bundle(), &k).ok());
	/* taken one at a time: a guard held inside the literal would still be held below */
	let unlocked = lock(&s.keys).is_some();
	let access = guests::view(&s);
	Ok(Overview {
		has_keys: decoy.is_some() || keyring::has_keys(&s.home),
		unlocked,
		address: decoy.unwrap_or_else(|| s.home.hostname().ok()),
		signer: signer.map(|k| enc::hex(&k)),
		bundle: bundle.map(|m| Bundle {
			seq: m.seq,
			files: m.files.len(),
		}),
		tor: tor::locate(settings.tor_bin.as_deref()).is_some(),
		access,
		settings,
		home: s.home.root().display().to_string(),
		os: std::env::consts::OS,
		version: env!("CARGO_PKG_VERSION"),
	})
}

#[tauri::command]
pub fn pulse(s: State<Shared>) -> Pulse {
	Pulse {
		tries: lock(&s.search).tries.load(Relaxed),
		live: lock(&s.live).clone(),
		hits: s.shelf.hits(),
		events: lock(&s.activity).last().map_or(0, |e| e.at),
	}
}

#[tauri::command]
pub fn activity(s: State<Shared>) -> Vec<Entry> {
	lock(&s.activity).clone()
}

struct Plan {
	key: Key,
	tor_bin: PathBuf,
	upstream: Option<Upstream>,
	access: Access,
}

/* Everything a run needs, gathered up front so `start` fails before changing state. */
fn plan(s: &Shared) -> Reply<Plan> {
	let keys = lock(&s.keys)
		.as_ref()
		.map(|k| (k.onion.clone(), k.signer.clone()));
	let (key, signer) = keys.ok_or("先にロックを解除してください。")?;
	let access = access::load(&s.home, &signer).map_err(say)?;
	let settings = Settings::load(&s.home).map_err(say)?;
	let tor_bin = tor::locate(settings.tor_bin.as_deref()).ok_or("Tor が見つかりません。")?;
	let upstream = match settings.proxy {
		true => Some(Upstream::parse(&settings.upstream).map_err(say)?),
		false => None,
	};
	Ok(Plan {
		key,
		tor_bin,
		upstream,
		access,
	})
}

/* The first time a site comes online, the app stops opening on the setup steps. */
fn onboard(home: &Home) {
	let Ok(settings) = Settings::load(home) else {
		return;
	};
	if !settings.onboarded {
		let _ = Settings {
			onboarded: true,
			..settings
		}
		.save(home);
	}
}

/* The parts of the shared state that a running publication reports into. */
struct Watch {
	home: Home,
	live: Arc<Mutex<Live>>,
	activity: Activity,
}

fn apply(s: &Watch, event: Event) {
	let mut live = lock(&s.live);
	match event {
		Event::Mirror(origin) => live.mirror = Some(origin),
		Event::Connecting(pct) => live.percent = pct,
		Event::Connected => live.phase = Phase::Announcing,
		Event::Online => {
			live.phase = Phase::Online;
			live.since = Some(now_ms());
			onboard(&s.home);
			note(&s.activity, "online", "公開されました");
		}
	}
}

/* Reports how a run ended, once the stop handle and the phase are cleared. */
fn finish(watch: &Watch, stop: &Stop, end: hermes::Result<()>) {
	/* clear the sender before the phase, so a new start cannot lose its own */
	lock(stop).take();
	let error = end.err().map(say);
	match &error {
		Some(e) => note(&watch.activity, "error", e.clone()),
		None => note(&watch.activity, "stop", "公開を止めました"),
	}
	*lock(&watch.live) = Live {
		error,
		..Live::default()
	};
}

#[tauri::command]
pub fn start(s: State<Shared>) -> Reply<()> {
	let plan = plan(&s)?;
	/*
	 * A run that is still shutting down keeps its phase until it is fully gone. Saying
	 * so matters: a restart meant to drop revoked invites must not pass for done.
	 */
	if running(&s) {
		return Err(
			"前の公開がまだ止まりきっていません。少し待ってからもう一度試してください。".into(),
		);
	}
	let (tx, rx) = oneshot::channel();
	*lock(&s.stop) = Some(tx);
	*lock(&s.live) = Live {
		phase: Phase::Connecting,
		tag: Some(guests::tag(&plan.access)),
		..Live::default()
	};
	note(&s.activity, "start", "公開を開始しました");
	let watch = Watch {
		home: s.home.clone(),
		live: s.live.clone(),
		activity: s.activity.clone(),
	};
	let (stop, shelf) = (s.stop.clone(), s.shelf.clone());
	async_runtime::spawn(async move {
		let home = &watch.home;
		let job = Publish {
			home,
			tor_bin: &plan.tor_bin,
			key: plan.key,
			upstream: plan.upstream,
			access: plan.access,
			tcp: false,
			shelf,
		};
		/* a dropped sender also resolves `rx`, which is the stop we want */
		let end = app::publish(job, |e| apply(&watch, e), async { drop(rx.await) }).await;
		finish(&watch, &stop, end);
	});
	Ok(())
}

#[tauri::command]
pub fn stop(s: State<Shared>) {
	lock(&s.stop).take();
}

/* The end of a log file. `kind` picks one of two fixed files; it is never a path. */
#[tauri::command]
pub fn log(s: State<Shared>, kind: String) -> Reply<String> {
	let name = match kind.as_str() {
		"tor" => "tor.log",
		"build" => "build.log",
		_ => return Err("unknown log".into()),
	};
	let text = fs::read(s.home.run().join(name)).unwrap_or_default();
	let start = text.len().saturating_sub(LOG_TAIL);
	Ok(String::from_utf8_lossy(&text[start..]).into_owned())
}

/* The address as a QR code, one character per module, row by row. */
#[tauri::command]
pub fn qr(s: State<Shared>) -> Reply<Qr> {
	let url = format!("http://{}/", s.home.hostname().map_err(say)?);
	let code = QrCode::new(url).map_err(|e| e.to_string())?;
	let cells = code.to_colors();
	let dark = |c: &Color| if *c == Color::Dark { '1' } else { '0' };
	Ok(Qr {
		size: cells.len().isqrt(),
		cells: cells.iter().map(dark).collect(),
	})
}
