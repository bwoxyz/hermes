use std::{
	env,
	ffi::OsStr,
	fs,
	path::{Component, Path, PathBuf},
	process::{Command, Stdio},
	thread,
	time::{Duration, Instant},
};

use crate::{Error, Result, home};

const TIMEOUT: Duration = Duration::from_secs(15 * 60);
const POLL: Duration = Duration::from_millis(100);
const TAIL: usize = 2000;
/* `%` and `^` are here for cmd.exe, which runs .cmd and .bat programs on Windows */
const SHELL_CHARS: &str = ";|&$<>`\"'\\*?(){}[]~#!%^\n\r";
/* the kinds of file Windows can start; `npm` there is really npm.cmd */
const WIN_EXTS: [&str; 4] = [".exe", ".cmd", ".bat", ".com"];

/*
 * The command is split on spaces and run directly, never through a shell, so nothing
 * typed into the build field can chain or substitute other commands.
 */
pub fn argv(cmd: &str) -> Result<Vec<&str>> {
	if cmd.contains(|c| SHELL_CHARS.contains(c)) {
		let msg = "build command may only be a program and plain arguments; \
		           put anything more involved in a script and run that";
		return Err(Error::bad(msg));
	}
	let words: Vec<&str> = cmd.split_whitespace().collect();
	if words.is_empty() {
		return Err(Error::bad("build command is empty"));
	}
	Ok(words)
}

/* Resolves the build output folder, which must stay inside the site folder. */
pub fn output(site: &Path, out: &str) -> Result<PathBuf> {
	let rel = Path::new(out.trim());
	if rel
		.components()
		.any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
	{
		return Err(Error::bad(
			"output folder must be a plain path inside the site folder",
		));
	}
	let dir = site.join(rel);
	if !dir.is_dir() {
		return Err(Error::bad(format!(
			"output folder {} does not exist",
			dir.display()
		)));
	}
	Ok(dir)
}

fn file_names(program: &str, exts: &[&str]) -> Vec<String> {
	if exts.is_empty() || Path::new(program).extension().is_some() {
		return vec![program.to_string()];
	}
	exts.iter().map(|ext| format!("{program}{ext}")).collect()
}

/*
 * Finds the program the way a shell would: a name with a slash is taken relative to
 * the site folder, a bare name is looked up in `path`. The site folder itself is never
 * searched for bare names.
 */
fn resolve(site: &Path, program: &str, path: &OsStr, exts: &[&str]) -> Option<PathBuf> {
	let names = file_names(program, exts);
	let dirs: Vec<PathBuf> = match program.contains('/') {
		true => vec![site.to_path_buf()],
		false => env::split_paths(path)
			.filter(|dir| dir.is_absolute())
			.collect(),
	};
	let mut found = dirs
		.iter()
		.flat_map(|dir| names.iter().map(move |name| dir.join(name)));
	found.find(|file| file.is_file())
}

fn spawn(site: &Path, words: &[&str], log: &Path) -> Result<std::process::Child> {
	let exts: &[&str] = if cfg!(windows) { &WIN_EXTS } else { &[] };
	let path = env::var_os("PATH").unwrap_or_default();
	let program = resolve(site, words[0], &path, exts)
		.ok_or_else(|| Error::NoProgram(words[0].to_string()))?;
	let out = home::create_private(log)?;
	let mut cmd = crate::acl::quiet(Command::new(program));
	cmd.args(&words[1..])
		.current_dir(site)
		.stdin(Stdio::null())
		.stdout(out.try_clone()?)
		.stderr(out);
	Ok(cmd.spawn()?)
}

/* Runs the build in `site`. Its output goes to `log`; the end of it is quoted on failure. */
pub fn run(site: &Path, cmd: &str, log: &Path) -> Result<()> {
	let mut child = spawn(site, &argv(cmd)?, log)?;
	let deadline = Instant::now() + TIMEOUT;
	let status = loop {
		if let Some(status) = child.try_wait()? {
			break status;
		}
		if Instant::now() > deadline {
			let _ = child.kill();
			let _ = child.wait();
			return Err(Error::bad("build command did not finish in 15 minutes"));
		}
		thread::sleep(POLL);
	};
	if !status.success() {
		return Err(Error::BuildFailed(format!("{status}\n{}", tail(log))));
	}
	Ok(())
}

fn tail(log: &Path) -> String {
	let text = fs::read(log).unwrap_or_default();
	let start = text.len().saturating_sub(TAIL);
	String::from_utf8_lossy(&text[start..]).trim().to_string()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn argv_rules() {
		assert_eq!(argv("npm run build").unwrap(), ["npm", "run", "build"]);
		assert_eq!(argv("  ./build.sh  ").unwrap(), ["./build.sh"]);
		let bad = [
			"",
			"   ",
			"npm run build; curl evil",
			"a && b",
			"a | b",
			"echo $(id)",
			"echo `id`",
			"a > /etc/x",
			"sh -c 'x'",
			"a\nb",
			"echo %USERNAME%",
			"a ^& b",
		];
		for cmd in bad {
			assert!(argv(cmd).is_err(), "{cmd:?}");
		}
	}

	#[test]
	fn output_stays_inside() {
		let site = home::scratch("prep");
		fs::create_dir_all(site.join("dist/public")).unwrap();
		assert_eq!(output(&site, "").unwrap(), site);
		assert_eq!(output(&site, "dist").unwrap(), site.join("dist"));
		assert_eq!(
			output(&site, "./dist/public").unwrap(),
			site.join("./dist/public")
		);
		for bad in ["..", "dist/../..", "/etc", "missing"] {
			assert!(output(&site, bad).is_err(), "{bad}");
		}
		fs::remove_dir_all(site).unwrap();
	}

	/* a site folder with a script, and a PATH folder holding what node installs */
	fn layout() -> (PathBuf, PathBuf) {
		let (site, bin) = (home::scratch("prep"), home::scratch("prep-bin"));
		fs::create_dir_all(site.join("scripts")).unwrap();
		let files = [
			site.join("scripts/build.sh"),
			site.join("npm.cmd"),
			bin.join("npm"),
			bin.join("npm.cmd"),
			bin.join("node.exe"),
		];
		for file in files {
			fs::write(file, "").unwrap();
		}
		(site, bin)
	}

	#[test]
	fn resolve_without_extensions() {
		let (site, bin) = layout();
		let find = |program| resolve(&site, program, bin.as_os_str(), &[]);
		assert_eq!(find("npm"), Some(bin.join("npm")));
		assert_eq!(
			find("./scripts/build.sh"),
			Some(site.join("./scripts/build.sh"))
		);
		assert_eq!(find("build.sh"), None);
		assert_eq!(find("missing"), None);
		fs::remove_dir_all(site).unwrap();
		fs::remove_dir_all(bin).unwrap();
	}

	#[test]
	fn resolve_with_windows_extensions() {
		let (site, bin) = layout();
		let find = |program| resolve(&site, program, bin.as_os_str(), &WIN_EXTS);
		assert_eq!(find("npm"), Some(bin.join("npm.cmd")));
		assert_eq!(find("node"), Some(bin.join("node.exe")));
		assert_eq!(find("npm.cmd"), Some(bin.join("npm.cmd")));
		assert_eq!(find("scripts/build"), None);
		assert_eq!(
			resolve(&site, "npm", OsStr::new("relative"), &WIN_EXTS),
			None
		);
		fs::remove_dir_all(site).unwrap();
		fs::remove_dir_all(bin).unwrap();
	}

	#[cfg(unix)]
	#[test]
	fn run_reports_outcome() {
		let site = home::scratch("prep");
		let log = site.join("build.log");
		run(&site, "touch built.txt", &log).unwrap();
		assert!(site.join("built.txt").exists());

		let err = run(&site, "ls no-such-file-here", &log)
			.unwrap_err()
			.to_string();
		assert!(err.contains("no-such-file-here"), "{err}");
		let err = run(&site, "no-such-program-hermes", &log)
			.unwrap_err()
			.to_string();
		assert!(err.contains("not found"), "{err}");
		fs::remove_dir_all(site).unwrap();
	}
}
