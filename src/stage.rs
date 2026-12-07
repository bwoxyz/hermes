use std::{
	fs::{self, DirEntry, FileType},
	io,
	path::Path,
};

use crate::{
	Error, Result,
	bundle::{self, Entry, Manifest},
	guard::{self, Finding},
	home,
};

/* the whole site is served from memory, so its size has to stay bounded */
pub const MAX_FILES: usize = 20_000;
pub const MAX_TOTAL: u64 = 512 << 20;
const MAX_DEPTH: usize = 32;
const MANIFEST: &str = "manifest.hermes";
const CLUTTER: [&str; 3] = ["Thumbs.db", "desktop.ini", "__MACOSX"];
const BACKUPS: [&str; 5] = [".bak", ".swp", ".orig", ".old", ".tmp"];

pub struct File {
	pub path: String,
	pub hash: [u8; 32],
	pub data: Vec<u8>,
}

#[derive(Default)]
pub struct Staged {
	pub files: Vec<File>,
	pub findings: Vec<Finding>,
	total: u64,
}

impl Staged {
	pub fn manifest(&self, seq: u64, origin: &str) -> Manifest {
		let entry = |f: &File| Entry {
			path: f.path.clone(),
			size: f.data.len() as u64,
			hash: f.hash,
		};
		Manifest {
			seq,
			origin: origin.to_string(),
			files: self.files.iter().map(entry).collect(),
		}
	}

	pub fn bytes(&self) -> u64 {
		self.files.iter().map(|f| f.data.len() as u64).sum()
	}
}

/* Reads and cleans a site directory in memory. The source is never modified. */
pub fn collect(src: &Path) -> Result<Staged> {
	let mut staged = Staged::default();
	walk(src, "", 0, &mut staged)?;
	staged.files.sort_by(|a, b| a.path.cmp(&b.path));
	if !staged.files.iter().any(|f| f.path == "index.html") {
		let msg = "no index.html at the top level; the front page will be a 404";
		staged
			.findings
			.push(Finding::new("no-index", "index.html", 0, msg));
	}
	Ok(staged)
}

fn walk(dir: &Path, prefix: &str, depth: usize, staged: &mut Staged) -> Result<()> {
	if depth > MAX_DEPTH {
		return Err(Error::bad(format!(
			"{prefix}: directories nested deeper than {MAX_DEPTH}"
		)));
	}
	let mut entries = fs::read_dir(dir)?.collect::<io::Result<Vec<DirEntry>>>()?;
	entries.sort_by_key(DirEntry::file_name);
	for entry in entries {
		let name = entry.file_name().to_string_lossy().into_owned();
		let path = format!("{prefix}{name}");
		let kind = entry.file_type()?;
		if let Some(why) = skip_reason(&name, &path, kind, os_hidden(&entry)) {
			let msg = format!("not published: {why}");
			staged
				.findings
				.push(Finding::new("not-published", &path, 0, msg));
		} else if kind.is_dir() {
			walk(&entry.path(), &format!("{path}/"), depth + 1, staged)?;
		} else {
			add(&entry.path(), path, staged)?;
		}
	}
	Ok(())
}

/* Windows marks hidden files with an attribute instead of a leading dot. */
#[cfg(windows)]
fn os_hidden(entry: &DirEntry) -> bool {
	use std::os::windows::fs::MetadataExt;
	const HIDDEN: u32 = 0x2;
	entry
		.metadata()
		.is_ok_and(|meta| meta.file_attributes() & HIDDEN != 0)
}

#[cfg(not(windows))]
fn os_hidden(_: &DirEntry) -> bool {
	false
}

fn skip_reason(name: &str, path: &str, kind: FileType, hidden: bool) -> Option<&'static str> {
	if hidden || name.starts_with('.') {
		return Some("hidden file");
	}
	if kind.is_symlink() {
		return Some("symbolic link");
	}
	if !kind.is_dir() && !kind.is_file() {
		return Some("not a regular file");
	}
	if CLUTTER.contains(&name) {
		return Some("system clutter");
	}
	if name.ends_with('~') || BACKUPS.iter().any(|ext| name.ends_with(ext)) {
		return Some("editor backup");
	}
	if bundle::check_path(path).is_err() {
		return Some("file name cannot be used in a URL safely");
	}
	None
}

fn add(src: &Path, path: String, staged: &mut Staged) -> Result<()> {
	staged.total += fs::metadata(src)?.len();
	if staged.files.len() >= MAX_FILES || staged.total > MAX_TOTAL {
		let mib = MAX_TOTAL >> 20;
		return Err(Error::bad(format!(
			"site is too large: limit is {MAX_FILES} files, {mib} MiB"
		)));
	}
	let data = guard::clean(&path, fs::read(src)?, &mut staged.findings);
	let hash = *blake3::hash(&data).as_bytes();
	staged.files.push(File { path, hash, data });
	Ok(())
}

/* Replaces the bundle directory with `files` and the signed manifest `blob`. */
pub fn write(dir: &Path, files: &[File], blob: &[u8]) -> Result<()> {
	let tmp = dir.with_extension("new");
	if tmp.exists() {
		fs::remove_dir_all(&tmp)?;
	}
	home::mkdir_inside(&tmp.join("files"))?;
	for f in files {
		let dst = tmp.join("files").join(&f.path);
		if let Some(parent) = dst.parent() {
			home::mkdir_inside(parent)?;
		}
		home::write_private(&dst, &f.data)?;
	}
	home::write_private(&tmp.join(MANIFEST), blob)?;
	if dir.exists() {
		fs::remove_dir_all(dir)?;
	}
	fs::rename(&tmp, dir)?;
	Ok(())
}

pub fn read_manifest(dir: &Path, signer: &[u8; 32]) -> Result<Manifest> {
	let path = dir.join(MANIFEST);
	if fs::metadata(&path)?.len() > bundle::MAX_MANIFEST as u64 {
		return Err(Error::bad("manifest is too large"));
	}
	bundle::verify(&fs::read(path)?, signer)
}

pub fn next_seq(dir: &Path, signer: &[u8; 32]) -> Result<u64> {
	if !dir.join(MANIFEST).exists() {
		return Ok(1);
	}
	let old = read_manifest(dir, signer)
		.map_err(|e| Error::bad(format!("existing bundle is unreadable ({e}); pass --seq")))?;
	old.seq
		.checked_add(1)
		.ok_or_else(|| Error::bad("sequence number overflow"))
}

/* Loads a bundle, trusting nothing on disk that the pinned signer did not sign. */
pub fn load(dir: &Path, signer: &[u8; 32]) -> Result<(Manifest, Vec<File>)> {
	let manifest = read_manifest(dir, signer).map_err(|e| {
		Error::bad(format!(
			"cannot load the staged site: {e}; run `hermes build`"
		))
	})?;
	let total = manifest
		.files
		.iter()
		.fold(0u64, |n, e| n.saturating_add(e.size));
	if manifest.files.len() > MAX_FILES || total > MAX_TOTAL {
		return Err(Error::bad("bundle is too large to serve"));
	}
	let files = manifest
		.files
		.iter()
		.map(|e| load_file(dir, e))
		.collect::<Result<_>>()?;
	Ok((manifest, files))
}

fn load_file(dir: &Path, e: &Entry) -> Result<File> {
	let changed = || {
		Error::bad(format!(
			"{}: content does not match the signed manifest",
			e.path
		))
	};
	let src = dir.join("files").join(&e.path);
	let meta = fs::symlink_metadata(&src).map_err(|_| changed())?;
	if !meta.is_file() || meta.len() != e.size {
		return Err(changed());
	}
	let data = fs::read(&src)?;
	if blake3::hash(&data).as_bytes() != &e.hash {
		return Err(changed());
	}
	Ok(File {
		path: e.path.clone(),
		hash: e.hash,
		data,
	})
}

#[cfg(test)]
mod tests {
	use ed25519_dalek::SigningKey;

	use super::*;
	use crate::guard::Level;

	const ORIGIN: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

	fn site() -> std::path::PathBuf {
		let dir = home::scratch("site");
		fs::create_dir_all(dir.join("css")).unwrap();
		fs::create_dir_all(dir.join(".git")).unwrap();
		fs::write(dir.join("index.html"), "<h1>hi</h1>").unwrap();
		fs::write(dir.join("css/site.css"), "body{}").unwrap();
		fs::write(dir.join("css.txt"), "sorts before css/").unwrap();
		fs::write(dir.join(".git/config"), "secret").unwrap();
		fs::write(dir.join(".env"), "TOKEN=1").unwrap();
		fs::write(dir.join("index.html~"), "old").unwrap();
		#[cfg(unix)]
		std::os::unix::fs::symlink("/etc/passwd", dir.join("passwd")).unwrap();
		dir
	}

	fn staged_bundle(key: &SigningKey) -> (std::path::PathBuf, std::path::PathBuf) {
		let src = site();
		let staged = collect(&src).unwrap();
		let dir = home::scratch("bundle").join("bundle");
		let blob = bundle::sign(&staged.manifest(1, ORIGIN), key).unwrap();
		write(&dir, &staged.files, &blob).unwrap();
		(src, dir)
	}

	#[test]
	fn collect_skips_private_files() {
		let src = site();
		let staged = collect(&src).unwrap();
		let paths: Vec<_> = staged.files.iter().map(|f| f.path.as_str()).collect();
		assert_eq!(paths, ["css.txt", "css/site.css", "index.html"]);
		/* the symbolic link exists only where the test could make one */
		assert_eq!(staged.findings.len(), if cfg!(unix) { 4 } else { 3 });
		assert!(staged.findings.iter().all(|f| f.level == Level::Info));
		fs::remove_dir_all(src).unwrap();
	}

	#[test]
	fn write_then_load() {
		let key = SigningKey::from_bytes(&[3; 32]);
		let pinned = key.verifying_key().to_bytes();
		let (src, dir) = staged_bundle(&key);
		let (manifest, files) = load(&dir, &pinned).unwrap();
		assert_eq!(manifest.seq, 1);
		assert_eq!(files.len(), 3);
		assert_eq!(next_seq(&dir, &pinned).unwrap(), 2);
		assert!(load(&dir, &[0; 32]).is_err());
		fs::remove_dir_all(src).unwrap();
	}

	#[test]
	fn load_detects_tampering() {
		let key = SigningKey::from_bytes(&[3; 32]);
		let pinned = key.verifying_key().to_bytes();
		let (src, dir) = staged_bundle(&key);
		let page = dir.join("files/index.html");

		fs::write(&page, "<h1>ho</h1>").unwrap();
		assert!(load(&dir, &pinned).is_err());

		fs::remove_file(&page).unwrap();
		#[cfg(unix)]
		{
			std::os::unix::fs::symlink("/etc/passwd", &page).unwrap();
			assert!(load(&dir, &pinned).is_err());
			fs::remove_file(&page).unwrap();
		}
		assert!(load(&dir, &pinned).is_err());
		fs::remove_dir_all(src).unwrap();
	}

	#[test]
	fn missing_index_warns() {
		let dir = home::scratch("empty");
		let staged = collect(&dir).unwrap();
		assert_eq!(staged.findings[0].level, Level::Warn);
		fs::remove_dir_all(dir).unwrap();
	}
}
