use std::{
	env,
	fs::{self, File},
	io::{self, Write},
	path::{Path, PathBuf},
};

use crate::{Error, Result, enc};

#[derive(Clone)]
pub struct Home {
	root: PathBuf,
}

impl Home {
	pub fn open(root: &Path) -> Result<Home> {
		mkdir_private(root)?;
		Ok(Home {
			root: absolute(root)?,
		})
	}

	pub fn root(&self) -> &Path {
		&self.root
	}

	pub fn onion_vault(&self) -> PathBuf {
		self.root.join("onion.vault")
	}

	pub fn sign_vault(&self) -> PathBuf {
		self.root.join("sign.vault")
	}

	pub fn bundle(&self) -> PathBuf {
		self.root.join("bundle")
	}

	pub fn duress_file(&self) -> PathBuf {
		self.root.join("duress.vault")
	}

	pub fn access_file(&self) -> PathBuf {
		self.root.join("access.vault")
	}

	pub fn settings_file(&self) -> PathBuf {
		self.root.join("settings.json")
	}

	pub fn run(&self) -> PathBuf {
		self.root.join("run")
	}

	pub fn hostname(&self) -> Result<String> {
		let text = fs::read_to_string(self.root.join("hostname")).map_err(|_| not_init())?;
		Ok(text.trim().to_string())
	}

	pub fn set_hostname(&self, host: &str) -> Result<()> {
		Ok(write_private(
			&self.root.join("hostname"),
			format!("{host}\n").as_bytes(),
		)?)
	}

	pub fn signer(&self) -> Result<[u8; 32]> {
		let text = fs::read_to_string(self.root.join("sign.pub")).map_err(|_| not_init())?;
		enc::unhex(text.trim())
			.and_then(|v| v.try_into().ok())
			.ok_or_else(|| Error::bad("sign.pub is not a 32-byte hex key"))
	}

	pub fn set_signer(&self, key: &[u8; 32]) -> Result<()> {
		let text = format!("{}\n", enc::hex(key));
		Ok(write_private(&self.root.join("sign.pub"), text.as_bytes())?)
	}
}

fn not_init() -> Error {
	Error::bad("this home has no keys yet; run `hermes init` first")
}

/* Where keys live when the user names no other place. */
pub fn default_dir() -> Option<PathBuf> {
	let (var, name) = match cfg!(windows) {
		true => ("LOCALAPPDATA", "Hermes"),
		false => ("HOME", ".hermes"),
	};
	let base = env::var_os(var).filter(|v| !v.is_empty())?;
	Some(PathBuf::from(base).join(name))
}

#[cfg(unix)]
fn absolute(root: &Path) -> io::Result<PathBuf> {
	fs::canonicalize(root)
}

/* canonicalize would give a \\?\ path here, which tor and joined a/b paths cannot use */
#[cfg(not(unix))]
fn absolute(root: &Path) -> io::Result<PathBuf> {
	std::path::absolute(root)
}

#[cfg(unix)]
mod os {
	use std::{
		fs::{self, DirBuilder, File, OpenOptions},
		io,
		os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
		path::Path,
	};

	pub fn mkdir(path: &Path, _top: bool) -> io::Result<()> {
		DirBuilder::new().recursive(true).mode(0o700).create(path)?;
		/* an existing directory keeps its old mode, so tighten it explicitly */
		fs::set_permissions(path, fs::Permissions::from_mode(0o700))
	}

	pub fn open_new(path: &Path) -> io::Result<File> {
		OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(path)
	}
}

#[cfg(not(unix))]
mod os {
	use std::{
		fs::{self, File, OpenOptions},
		io,
		path::Path,
	};

	/* files and folders made inside a protected folder inherit its access list */
	pub fn mkdir(path: &Path, top: bool) -> io::Result<()> {
		fs::create_dir_all(path)?;
		if top {
			crate::acl::private(path)?;
		}
		Ok(())
	}

	pub fn open_new(path: &Path) -> io::Result<File> {
		OpenOptions::new().write(true).create_new(true).open(path)
	}
}

/* Creates a folder that only this user can enter, wherever it is. */
pub fn mkdir_private(path: &Path) -> io::Result<()> {
	os::mkdir(path, true)
}

/* For folders below one that `mkdir_private` already made. */
pub fn mkdir_inside(path: &Path) -> io::Result<()> {
	os::mkdir(path, false)
}

/* A new, empty file that replaces whatever was at `path`. */
pub fn create_private(path: &Path) -> io::Result<File> {
	let _ = fs::remove_file(path);
	os::open_new(path)
}

pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
	let tmp = path.with_extension("tmp");
	let mut f = create_private(&tmp)?;
	f.write_all(data)?;
	f.sync_all()?;
	fs::rename(&tmp, path)
}

#[cfg(test)]
pub(crate) fn scratch(tag: &str) -> PathBuf {
	let mut id = [0u8; 8];
	getrandom::fill(&mut id).unwrap();
	let dir = env::temp_dir().join(format!("hermes-{tag}-{}", enc::hex(&id)));
	mkdir_inside(&dir).unwrap();
	dir
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn write_replaces() {
		let dir = scratch("home");
		let file = dir.join("secret");
		write_private(&file, b"x").unwrap();
		write_private(&file, b"yy").unwrap();
		assert_eq!(fs::read(&file).unwrap(), b"yy");
		assert!(!dir.join("secret.tmp").exists());
		fs::remove_dir_all(dir).unwrap();
	}

	#[cfg(unix)]
	#[test]
	fn private_modes() {
		use std::os::unix::fs::PermissionsExt;
		let dir = scratch("home");
		let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
		write_private(&dir.join("secret"), b"x").unwrap();
		mkdir_private(&dir.join("a/b")).unwrap();
		assert_eq!(mode(&dir.join("secret")), 0o600);
		assert_eq!(mode(&dir.join("a/b")), 0o700);
		assert_eq!(mode(&dir), 0o700);
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn pinned_values_roundtrip() {
		let dir = scratch("home");
		let home = Home::open(&dir).unwrap();
		assert!(home.hostname().is_err());
		home.set_hostname("abc.onion").unwrap();
		home.set_signer(&[7; 32]).unwrap();
		assert_eq!(home.hostname().unwrap(), "abc.onion");
		assert_eq!(home.signer().unwrap(), [7; 32]);
		fs::remove_dir_all(dir).unwrap();
	}
}
