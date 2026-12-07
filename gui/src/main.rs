/* a release build on Windows must not open a console window behind the app */
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod access;
mod keys;
mod live;
mod site;

use std::{
	path::PathBuf,
	sync::{Arc, Mutex, MutexGuard},
	time::{SystemTime, UNIX_EPOCH},
};

use hermes::{
	Error,
	home::{self, Home},
	keyring::Keys,
	serve::Shelf,
	vanity::Progress,
};
use serde::Serialize;
use tauri::async_runtime;
use tokio::sync::oneshot;

/*
 * Unlocked keys stay in this process only; the webview never receives them. It gets
 * the public address, the public signing key and status, nothing else. Paths for
 * anything that reads or writes key material come from native dialogs opened here,
 * never from the webview.
 */
struct Shared {
	home: Home,
	keys: Mutex<Option<Keys>>,
	search: Mutex<Arc<Progress>>,
	live: Arc<Mutex<live::Live>>,
	stop: Stop,
	shelf: Arc<Shelf>,
	activity: Activity,
	/* set once the duress passphrase has erased the home; see keys::guarded */
	decoy: Mutex<Option<keys::Decoy>>,
}

/* What happened since the app started, newest last. Kept in memory only. */
#[derive(Clone, Serialize)]
struct Entry {
	at: u64,
	kind: &'static str,
	text: String,
}

type Activity = Arc<Mutex<Vec<Entry>>>;

/* dropping the sender is what tells a running publication to stop */
type Stop = Arc<Mutex<Option<oneshot::Sender<()>>>>;

const MAX_ACTIVITY: usize = 50;

fn now_ms() -> u64 {
	let since = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default();
	since.as_millis() as u64
}

fn note(activity: &Activity, kind: &'static str, text: impl Into<String>) {
	let mut list = lock(activity);
	list.push(Entry {
		at: now_ms(),
		kind,
		text: text.into(),
	});
	let extra = list.len().saturating_sub(MAX_ACTIVITY);
	list.drain(..extra);
}

type Reply<T> = Result<T, String>;

/* a poisoned lock only means another command panicked; the data is still usable */
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
	m.lock().unwrap_or_else(|e| e.into_inner())
}

fn say(e: Error) -> String {
	match e {
		Error::Auth => "パスフレーズが違います。".into(),
		Error::Tor(msg) => format!("Tor でエラーが起きました（{msg}）"),
		Error::HasKeys => "すでに鍵があります。上書きはしません。".into(),
		Error::WeakPass => "パスフレーズは 8 文字以上にしてください。".into(),
		Error::DuressShort => format!(
			"キルスイッチのパスフレーズは {} 文字以上にしてください。",
			hermes::duress::MIN_LEN
		),
		Error::DuressSame => "通常のパスフレーズとは別のものにしてください。".into(),
		Error::InviteTaken(_) => "同じ名前の招待キーがすでにあります。".into(),
		Error::InviteLimit => format!("招待キーは {} 件までです。", hermes::access::MAX_INVITES),
		Error::NotBackup => "Hermes のバックアップファイルではないか、壊れています。".into(),
		Error::NotTorKey => "そのフォルダに Tor の鍵（hs_ed25519_secret_key）がありません。".into(),
		Error::NoProgram(name) => format!(
			"ビルド用のプログラム「{name}」が見つかりません。\
			 ターミナルから hermes-gui を起動すると見つかることがあります。"
		),
		Error::BuildFailed(log) => format!("ビルドに失敗しました。\n{log}"),
		Error::NoUpstream(at) => {
			format!("{at} で動いているアプリが見つかりません。先にアプリを起動してください。")
		}
		other => other.to_string(),
	}
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Reply<T> + Send + 'static) -> Reply<T> {
	async_runtime::spawn_blocking(f)
		.await
		.map_err(|e| e.to_string())?
}

fn shared() -> Shared {
	let dir = std::env::var_os("HERMES_HOME")
		.map(PathBuf::from)
		.or_else(home::default_dir)
		.expect("no home folder found; set HERMES_HOME");
	Shared {
		home: Home::open(&dir).expect("cannot create the hermes home directory"),
		keys: Mutex::default(),
		search: Mutex::default(),
		live: Arc::default(),
		stop: Arc::default(),
		shelf: Arc::default(),
		activity: Arc::default(),
		decoy: Mutex::default(),
	}
}

fn main() {
	tauri::Builder::default()
		.plugin(tauri_plugin_dialog::init())
		.manage(shared())
		.invoke_handler(tauri::generate_handler![
			access::invite_add,
			access::invite_revoke,
			access::set_phrase,
			keys::unlock,
			keys::lock_keys,
			keys::reset,
			keys::set_duress,
			keys::clear_duress,
			keys::create,
			keys::cancel_search,
			keys::restore,
			keys::adopt,
			keys::backup,
			keys::rekey,
			keys::export_tor,
			site::settings,
			site::save_site,
			site::save_mode,
			site::pick_tor,
			site::clear_tor,
			site::pick_folder,
			site::check,
			site::build,
			live::overview,
			live::pulse,
			live::start,
			live::stop,
			live::log,
			live::activity,
			live::qr
		])
		.run(tauri::generate_context!())
		.expect("cannot start the window");
}
