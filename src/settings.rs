use std::{fs, io::ErrorKind, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
	Error, Result,
	home::{self, Home},
};

/* What the desktop app remembers between runs. Nothing in here is secret. */
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
	pub source: Option<PathBuf>,
	pub build_cmd: String,
	pub out_dir: String,
	pub proxy: bool,
	pub upstream: String,
	pub tor_bin: Option<PathBuf>,
	/* the site has been online once, so the app opens on its home view */
	pub onboarded: bool,
}

impl Settings {
	pub fn load(home: &Home) -> Result<Settings> {
		let text = match fs::read_to_string(home.settings_file()) {
			Ok(text) => text,
			Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Settings::default()),
			Err(e) => return Err(e.into()),
		};
		serde_json::from_str(&text).map_err(|e| Error::bad(format!("settings.json: {e}")))
	}

	pub fn save(&self, home: &Home) -> Result<()> {
		let text = serde_json::to_string_pretty(self)
			.map_err(|e| Error::bad(format!("cannot encode settings: {e}")))?;
		Ok(home::write_private(&home.settings_file(), text.as_bytes())?)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn roundtrip_and_defaults() {
		let dir = home::scratch("settings");
		let home = Home::open(&dir).unwrap();
		assert_eq!(Settings::load(&home).unwrap(), Settings::default());
		let s = Settings {
			source: Some("/sites/blog".into()),
			build_cmd: "npm run build".into(),
			out_dir: "dist".into(),
			..Settings::default()
		};
		s.save(&home).unwrap();
		assert_eq!(Settings::load(&home).unwrap(), s);
		fs::write(home.settings_file(), "{\"proxy\": true}").unwrap();
		assert!(Settings::load(&home).unwrap().proxy);
		fs::write(home.settings_file(), "not json").unwrap();
		assert!(Settings::load(&home).is_err());
		fs::remove_dir_all(dir).unwrap();
	}
}
