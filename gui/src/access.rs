use ed25519_dalek::SigningKey;
use hermes::{
	access::{self, Access},
	enc,
};
use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::{Reply, Shared, blocking, live, lock, note, say};

/* What the window may know about the list: names, never keys. */
#[derive(Serialize)]
pub struct View {
	invites: Vec<String>,
	phrase: bool,
	tag: String,
}

/* Changes with the set of invite keys, so the window can tell a stale publication. */
pub fn tag(access: &Access) -> String {
	let mut hash = blake3::Hasher::new();
	for client in access.clients() {
		hash.update(&client);
	}
	enc::hex(&hash.finalize().as_bytes()[..8])
}

pub fn view(s: &Shared) -> Option<View> {
	let signer = lock(&s.keys).as_ref().map(|k| k.signer.clone())?;
	let access = access::load(&s.home, &signer).ok()?;
	Some(View {
		invites: access.invites.iter().map(|i| i.name.clone()).collect(),
		phrase: access.phrase.is_some(),
		tag: tag(&access),
	})
}

fn signer(s: &Shared) -> Reply<SigningKey> {
	let key = lock(&s.keys).as_ref().map(|k| k.signer.clone());
	key.ok_or_else(|| "先にロックを解除してください。".into())
}

/*
 * Returns the invited person's private key. It is theirs, not this site's: the window
 * shows it once so it can be passed on, and nothing here keeps it.
 */
#[tauri::command]
pub async fn invite_add(s: State<'_, Shared>, name: String) -> Reply<String> {
	let (home, signer) = (s.home.clone(), signer(&s)?);
	let key = blocking(move || {
		let name = access::clean_name(&name)
			.map_err(|_| format!("名前は 1〜{} 文字で入力してください。", access::MAX_NAME))?;
		let key = access::invite(&home, &signer, &name).map_err(say)?;
		Ok(key.to_string())
	})
	.await?;
	note(&s.activity, "access", "招待キーを発行しました");
	Ok(key)
}

#[tauri::command]
pub async fn invite_revoke(s: State<'_, Shared>, name: String) -> Reply<()> {
	let (home, signer) = (s.home.clone(), signer(&s)?);
	blocking(move || access::revoke(&home, &signer, &name).map_err(say)).await?;
	note(&s.activity, "access", "招待キーを取り消しました");
	Ok(())
}

/* An empty phrase removes it. A site that is online asks from the next request on. */
#[tauri::command]
pub async fn set_phrase(s: State<'_, Shared>, phrase: String) -> Reply<()> {
	let (home, signer) = (s.home.clone(), signer(&s)?);
	let given = Zeroizing::new(phrase);
	let phrase = match given.trim() {
		"" => None,
		text => Some(
			access::clean_phrase(text)
				.map(Zeroizing::new)
				.map_err(|_| {
					format!(
						"閲覧パスワードは {}〜{} 文字で入力してください。",
						access::MIN_PHRASE,
						access::MAX_PHRASE
					)
				})?,
		),
	};
	let stored = phrase.clone();
	blocking(move || {
		access::set_phrase(&home, &signer, stored.as_ref().map(|p| p.as_str())).map_err(say)
	})
	.await?;
	if live::running(&s) {
		s.shelf.set_gate(phrase.as_ref().map(|p| p.as_str()));
	}
	let text = match phrase {
		Some(_) => "閲覧パスワードを設定しました",
		None => "閲覧パスワードを解除しました",
	};
	note(&s.activity, "access", text);
	Ok(())
}
