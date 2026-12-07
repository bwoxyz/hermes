use std::{
	fs,
	path::PathBuf,
	sync::{Arc, Mutex, atomic::Ordering::Relaxed},
	time::Duration,
};

use hermes::{
	Error, duress,
	home::{self, Home},
	keyring::{self, Keys},
	serve::Shelf,
	vanity::{Prefix, Progress},
	vault,
};
use tauri::{AppHandle, State, async_runtime};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};
use zeroize::Zeroizing;

use crate::{Activity, Reply, Shared, Stop, blocking, live, lock, note, say};

const MAX_BACKUP: u64 = 64 << 10;
const STOP_POLLS: u32 = 100;
const STOP_POLL: Duration = Duration::from_millis(100);

/* Shows a native dialog off the main thread and returns the chosen path. */
async fn choose<F>(app: &AppHandle, pick: F) -> Option<PathBuf>
where
	F: FnOnce(FileDialogBuilder<tauri::Wry>) -> Option<tauri_plugin_dialog::FilePath>,
	F: Send + 'static,
{
	let app = app.clone();
	let picked = async_runtime::spawn_blocking(move || pick(app.dialog().file())).await;
	picked.ok()??.into_path().ok()
}

pub async fn choose_folder(app: &AppHandle) -> Option<PathBuf> {
	choose(app, |d| d.blocking_pick_folder()).await
}

pub async fn choose_file(app: &AppHandle) -> Option<PathBuf> {
	choose(app, |d| d.blocking_pick_file()).await
}

/* What erasing needs, owned, so that it can go on after the command has answered. */
struct Leftovers {
	home: Home,
	live: Arc<Mutex<live::Live>>,
	stop: Stop,
	shelf: Arc<Shelf>,
	activity: Activity,
}

impl Leftovers {
	fn of(s: &Shared) -> Leftovers {
		Leftovers {
			home: s.home.clone(),
			live: s.live.clone(),
			stop: s.stop.clone(),
			shelf: s.shelf.clone(),
			activity: s.activity.clone(),
		}
	}

	/*
	 * Takes the site offline and erases the home. Tor has to let go of its files
	 * before they can be removed, so the wipe comes after it stops.
	 */
	async fn clear(self) -> Reply<()> {
		lock(&self.stop).take();
		for _ in 0..STOP_POLLS {
			if !live::busy(&self.live) {
				break;
			}
			tokio::time::sleep(STOP_POLL).await;
		}
		self.shelf.clear();
		lock(&self.activity).clear();
		let home = self.home;
		blocking(move || keyring::wipe(&home).map_err(say)).await
	}
}

/* Erases the home and everything this process remembers of it. The keys go first. */
async fn erase(s: &Shared) -> Reply<()> {
	lock(&s.keys).take();
	lock(&s.decoy).take();
	let home = s.home.clone();
	let _ = blocking(move || keyring::shred_secrets(&home).map_err(|e| e.to_string())).await;
	Leftovers::of(s).clear().await
}

/*
 * Left behind by the duress passphrase. Until the app is closed, the window shows a
 * locked home with the old address, and every further passphrase is checked against
 * `blob`, the old duress file, so it takes as long to be refused as a real attempt.
 */
pub struct Decoy {
	pub address: Option<String>,
	blob: Vec<u8>,
}

/*
 * Runs `step`, which opens the keys with `pass`. If `pass` is the duress passphrase,
 * the key files are gone before this returns, the rest of the home is erased in the
 * background, and the caller still gets the step's own "wrong passphrase": the same
 * words, in about the same time, with the window falling back to the lock.
 */
async fn guarded<T: Send + 'static>(
	s: &Shared,
	pass: Zeroizing<String>,
	step: impl FnOnce(&Home, &str) -> hermes::Result<T> + Send + 'static,
) -> Reply<T> {
	let home = s.home.clone();
	let (out, decoy) = blocking(move || {
		let out = step(&home, &pass);
		if !matches!(out, Err(Error::Auth)) {
			return Ok((out, None));
		}
		/* read before anything is shredded */
		let blob = fs::read(home.duress_file()).unwrap_or_default();
		let address = home.hostname().ok();
		let decoy = duress::tripped(&home, &pass, &out).then_some(Decoy { address, blob });
		Ok((out, decoy))
	})
	.await?;
	if let Some(decoy) = decoy {
		lock(&s.keys).take();
		*lock(&s.decoy) = Some(decoy);
		async_runtime::spawn(Leftovers::of(s).clear());
	}
	out.map_err(say)
}

#[tauri::command]
pub async fn unlock(s: State<'_, Shared>, pass: String) -> Reply<()> {
	let pass = Zeroizing::new(pass);
	let decoy = lock(&s.decoy).as_ref().map(|d| d.blob.clone());
	if let Some(blob) = decoy {
		/* what a real wrong guess costs: the onion vault, then the duress check */
		blocking(move || {
			let _ = vault::open("onion", pass.as_bytes(), &blob);
			let _ = vault::open("duress", pass.as_bytes(), &blob);
			Ok(())
		})
		.await?;
		return Err(say(Error::Auth));
	}
	let keys = guarded(&s, pass, keyring::unlock).await?;
	*lock(&s.keys) = Some(keys);
	Ok(())
}

/* `word` is the start of the address, typed by the user so a stray click erases nothing. */
#[tauri::command]
pub async fn reset(s: State<'_, Shared>, word: String) -> Reply<()> {
	let shown = lock(&s.decoy).as_ref().map(|d| d.address.clone());
	let want = shown
		.unwrap_or_else(|| s.home.hostname().ok())
		.map_or("reset".into(), |h| h.chars().take(6).collect::<String>());
	if word.trim() != want {
		return Err(format!(
			"確認の文字が違います。「{want}」と入力してください。"
		));
	}
	erase(&s).await
}

/* The length and sameness checks come after the passphrase, as they do in the library. */
#[tauri::command]
pub async fn set_duress(s: State<'_, Shared>, pass: String, word: String) -> Reply<()> {
	let (pass, word) = (Zeroizing::new(pass), Zeroizing::new(word));
	guarded(&s, pass, move |home, pass| duress::set(home, pass, &word)).await
}

#[tauri::command]
pub async fn clear_duress(s: State<'_, Shared>, pass: String) -> Reply<()> {
	guarded(&s, Zeroizing::new(pass), duress::clear).await
}

/*
 * Forgets the unlocked keys. A site that is online stays online: tor already holds
 * the onion key, and nothing here is needed again until the next change.
 */
#[tauri::command]
pub fn lock_keys(s: State<Shared>) {
	lock(&s.keys).take();
}

/* Returns false when the search was cancelled. */
#[tauri::command]
pub async fn create(s: State<'_, Shared>, prefix: String, pass: String) -> Reply<bool> {
	let pass = Zeroizing::new(pass);
	let prefix = Prefix::parse(&prefix)
		.map_err(|_| "先頭の文字に使えるのは a〜z と 2〜7 で、16 文字までです。".to_string())?;
	let progress = Arc::new(Progress::default());
	*lock(&s.search) = progress.clone();
	/* one core stays free so the window keeps responding */
	let cores = std::thread::available_parallelism().map_or(1, usize::from);
	let home = s.home.clone();
	let keys = blocking(move || {
		keyring::create(&home, &prefix, (cores - 1).max(1), &pass, &progress).map_err(say)
	})
	.await?;
	let found = keys.is_some();
	if let Some(keys) = &keys {
		note(
			&s.activity,
			"key",
			format!("アドレスを生成しました（{}）", keys.onion.address()),
		);
	}
	*lock(&s.keys) = keys;
	Ok(found)
}

#[tauri::command]
pub fn cancel_search(s: State<Shared>) {
	lock(&s.search).stop.store(true, Relaxed);
}

async fn settle(
	s: &State<'_, Shared>,
	job: impl FnOnce() -> Reply<Keys> + Send + 'static,
) -> Reply<bool> {
	*lock(&s.keys) = Some(blocking(job).await?);
	Ok(true)
}

/* Each of the commands below returns false when the user closed the dialog. */

#[tauri::command]
pub async fn restore(app: AppHandle, s: State<'_, Shared>, pass: String) -> Reply<bool> {
	let pass = Zeroizing::new(pass);
	let Some(file) = choose_file(&app).await else {
		return Ok(false);
	};
	let home = s.home.clone();
	let job = move || {
		let size = fs::metadata(&file).map_err(|e| e.to_string())?.len();
		if size > MAX_BACKUP {
			return Err(say(hermes::Error::NotBackup));
		}
		let blob = fs::read(&file).map_err(|e| e.to_string())?;
		keyring::restore(&home, &blob, &pass).map_err(say)
	};
	settle(&s, job).await
}

#[tauri::command]
pub async fn adopt(app: AppHandle, s: State<'_, Shared>, pass: String) -> Reply<bool> {
	let pass = Zeroizing::new(pass);
	let Some(dir) = choose_folder(&app).await else {
		return Ok(false);
	};
	let home = s.home.clone();
	settle(&s, move || keyring::adopt(&home, &dir, &pass).map_err(say)).await
}

#[tauri::command]
pub async fn backup(app: AppHandle, s: State<'_, Shared>) -> Reply<bool> {
	let blob = keyring::backup(&s.home).map_err(say)?;
	let save = |d: FileDialogBuilder<tauri::Wry>| {
		d.set_file_name("hermes-backup.hbk").blocking_save_file()
	};
	let Some(file) = choose(&app, save).await else {
		return Ok(false);
	};
	home::write_private(&file, &blob).map_err(|e| e.to_string())?;
	note(&s.activity, "key", "バックアップを保存しました");
	Ok(true)
}

#[tauri::command]
pub async fn rekey(s: State<'_, Shared>, old: String, new: String) -> Reply<()> {
	let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
	guarded(&s, old, move |home, old| keyring::rekey(home, old, &new)).await
}

/*
 * The one place a key leaves unencrypted. The passphrase is asked again, so an
 * unlocked and unattended window is not enough to take the key.
 */
#[tauri::command]
pub async fn export_tor(app: AppHandle, s: State<'_, Shared>, pass: String) -> Reply<bool> {
	let key = guarded(&s, Zeroizing::new(pass), keyring::onion_key).await?;
	let Some(dir) = choose_folder(&app).await else {
		return Ok(false);
	};
	/* a new subfolder, because the export tightens the folder's permissions */
	key.export_tor(&dir.join("hermes-onion-key")).map_err(say)?;
	Ok(true)
}
