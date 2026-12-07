use std::path::PathBuf;

use hermes::{
	app,
	guard::{Finding, Level},
	prep,
	proxy::Upstream,
	settings::Settings,
	stage,
};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{
	Reply, Shared, blocking,
	keys::{choose_file, choose_folder},
	live, lock, note, say,
};

#[derive(Serialize)]
pub struct Report {
	findings: Vec<Finding>,
	files: usize,
	bytes: u64,
	warns: usize,
	seq: Option<u64>,
}

fn report(staged: &stage::Staged, seq: Option<u64>) -> Report {
	let warns = staged
		.findings
		.iter()
		.filter(|f| f.level == Level::Warn)
		.count();
	let mut findings = staged.findings.clone();
	findings.sort_by(|a, b| (b.level, &a.path, a.line).cmp(&(a.level, &b.path, b.line)));
	Report {
		findings,
		files: staged.files.len(),
		bytes: staged.bytes(),
		warns,
		seq,
	}
}

fn load(s: &Shared) -> Reply<Settings> {
	Settings::load(&s.home).map_err(say)
}

fn source(settings: &Settings) -> Reply<PathBuf> {
	settings
		.source
		.clone()
		.ok_or_else(|| "先にフォルダを選んでください。".to_string())
}

#[tauri::command]
pub fn settings(s: State<Shared>) -> Reply<Settings> {
	load(&s)
}

#[tauri::command]
pub fn save_site(s: State<Shared>, build_cmd: String, out_dir: String) -> Reply<()> {
	let (build_cmd, out_dir) = (build_cmd.trim().to_string(), out_dir.trim().to_string());
	if !build_cmd.is_empty() {
		prep::argv(&build_cmd).map_err(|_| {
			"コマンドに使えるのは、プログラム名と単純な引数だけです（&&、|、引用符などは不可）。\
			 複雑な手順はスクリプトにまとめて、それを指定してください。"
				.to_string()
		})?;
	}
	Settings {
		build_cmd,
		out_dir,
		..load(&s)?
	}
	.save(&s.home)
	.map_err(say)
}

#[tauri::command]
pub fn save_mode(s: State<Shared>, proxy: bool, upstream: String) -> Reply<()> {
	if proxy {
		Upstream::parse(&upstream).map_err(|_| {
			"プロキシできるのはローカルのアプリだけです。3000 や 127.0.0.1:3000 の形式で入力してください。"
				.to_string()
		})?;
	}
	Settings {
		proxy,
		upstream: upstream.trim().to_string(),
		..load(&s)?
	}
	.save(&s.home)
	.map_err(say)
}

#[tauri::command]
pub async fn pick_tor(app: AppHandle, s: State<'_, Shared>) -> Reply<bool> {
	/* the program that is handed the onion key is chosen here, never typed in the window */
	let Some(file) = choose_file(&app).await else {
		return Ok(false);
	};
	save_tor(&s, Some(file))?;
	Ok(true)
}

/* Goes back to finding tor on its own. */
#[tauri::command]
pub fn clear_tor(s: State<Shared>) -> Reply<()> {
	save_tor(&s, None)
}

fn save_tor(s: &Shared, tor_bin: Option<PathBuf>) -> Reply<()> {
	Settings {
		tor_bin,
		..load(s)?
	}
	.save(&s.home)
	.map_err(say)
}

/* The folder dialog is opened from here, so the webview needs no dialog permission. */
#[tauri::command]
pub async fn pick_folder(app: AppHandle, s: State<'_, Shared>) -> Reply<bool> {
	let Some(dir) = choose_folder(&app).await else {
		return Ok(false);
	};
	Settings {
		source: Some(dir),
		..load(&s)?
	}
	.save(&s.home)
	.map_err(say)?;
	Ok(true)
}

/* Runs the build command, if any, then inspects what it produced. */
#[tauri::command]
pub async fn check(s: State<'_, Shared>) -> Reply<Report> {
	let (home, settings) = (s.home.clone(), load(&s)?);
	let site = source(&settings)?;
	blocking(move || {
		let folder = app::prepare(&home, &site, &settings.build_cmd, &settings.out_dir);
		let staged = stage::collect(&folder.map_err(say)?).map_err(say)?;
		Ok(report(&staged, None))
	})
	.await
}

/*
 * Stages what `check` looked at, without building again. With warnings and without
 * `force`, nothing is staged and `seq` stays empty. A site that is online in folder
 * mode starts serving the new version at once.
 */
#[tauri::command]
pub async fn build(s: State<'_, Shared>, force: bool) -> Reply<Report> {
	let signer = lock(&s.keys).as_ref().map(|k| k.signer.clone());
	let signer = signer.ok_or("先にロックを解除してください。")?;
	let (home, settings) = (s.home.clone(), load(&s)?);
	let site = source(&settings)?;
	let on_air = live::running(&s) && !settings.proxy;
	let (shelf, activity) = (s.shelf.clone(), s.activity.clone());
	blocking(move || {
		let folder = prep::output(&site, &settings.out_dir).map_err(say)?;
		let staged = stage::collect(&folder).map_err(say)?;
		let draft = report(&staged, None);
		if draft.warns > 0 && !force {
			return Ok(draft);
		}
		let seq = app::build(&home, &staged, None, &signer).map_err(say)?;
		if on_air {
			app::reload(&home, &shelf).map_err(say)?;
		}
		let what = if on_air {
			"公開中のサイトを更新しました"
		} else {
			"サイトを取り込みました"
		};
		note(
			&activity,
			"site",
			format!("{what}（{seq} 回目、{} ファイル）", staged.files.len()),
		);
		Ok(report(&staged, Some(seq)))
	})
	.await
}
