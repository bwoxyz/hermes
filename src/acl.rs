use std::{
	env, io,
	path::{Path, PathBuf},
	process::Command,
	sync::OnceLock,
};

/*
 * Windows only. Unix keeps other accounts out of a folder with mode bits; here the
 * same takes an access list, set with the system's own icacls.
 */

/* CREATE_NO_WINDOW: a console program started from the desktop app opens no window */
pub const NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub fn quiet(mut cmd: Command) -> Command {
	std::os::windows::process::CommandExt::creation_flags(&mut cmd, NO_WINDOW);
	cmd
}

#[cfg(not(windows))]
pub fn quiet(cmd: Command) -> Command {
	cmd
}

/* The full path, so a same-named program earlier in PATH cannot stand in. */
fn system(name: &str) -> Command {
	let root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
	quiet(Command::new(
		PathBuf::from(root).join("System32").join(name),
	))
}

/* `whoami /user /fo csv /nh` prints "machine\name","S-1-5-21-..." */
fn parse_sid(out: &str) -> Option<&str> {
	let sid = out.trim().rsplit(',').next()?.trim_matches('"');
	let plain = sid.bytes().skip(2).all(|b| b.is_ascii_digit() || b == b'-');
	(sid.starts_with("S-1-") && plain).then_some(sid)
}

fn sid() -> io::Result<&'static str> {
	static SID: OnceLock<Option<String>> = OnceLock::new();
	let found = SID.get_or_init(|| {
		let out = system("whoami.exe")
			.args(["/user", "/fo", "csv", "/nh"])
			.output()
			.ok()?;
		parse_sid(&String::from_utf8_lossy(&out.stdout)).map(str::to_string)
	});
	found
		.as_deref()
		.ok_or_else(|| io::Error::other("cannot find this account's SID"))
}

fn icacls(dir: &Path, args: &[&str]) -> io::Result<()> {
	let out = system("icacls.exe").arg(dir).args(args).output()?;
	if !out.status.success() {
		return Err(io::Error::other(format!(
			"icacls could not protect {}",
			dir.display()
		)));
	}
	Ok(())
}

/* Leaves this account as the only one allowed in, for the folder and what it will hold. */
fn restrict(dir: &Path) -> io::Result<()> {
	/* grant first: if the second step fails, the folder is still usable */
	icacls(dir, &["/grant:r", &format!("*{}:(OI)(CI)F", sid()?)])?;
	icacls(dir, &["/inheritance:r"])
}

fn inside(dir: &str, profile: &str) -> bool {
	let norm = |s: &str| s.replace('/', "\\").trim_end_matches('\\').to_lowercase();
	let (dir, profile) = (norm(dir), norm(profile));
	let climbs = dir.split('\\').any(|part| part == "..");
	!profile.is_empty() && !climbs && dir.starts_with(&format!("{profile}\\"))
}

pub fn private(dir: &Path) -> io::Result<()> {
	let Err(e) = restrict(dir) else {
		return Ok(());
	};
	/* a folder inside the user profile is closed to other accounts as it is */
	let profile = env::var("USERPROFILE").unwrap_or_default();
	let dir = std::path::absolute(dir)?;
	if inside(&dir.to_string_lossy(), &profile) {
		return Ok(());
	}
	Err(e)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sid_from_whoami() {
		let out = "\"desktop-ab12\\alice\",\"S-1-5-21-1004336348-1177238915-682003330-1001\"\r\n";
		assert_eq!(
			parse_sid(out),
			Some("S-1-5-21-1004336348-1177238915-682003330-1001")
		);
		for bad in [
			"",
			"alice",
			"\"a\",\"S-1-5-21 & calc\"",
			"\"a\",\"X-1-5\"",
			"USER INFORMATION",
		] {
			assert_eq!(parse_sid(bad), None, "{bad}");
		}
	}

	#[test]
	fn profile_containment() {
		let profile = "C:\\Users\\Alice";
		assert!(inside("C:\\Users\\Alice\\AppData\\Local\\Hermes", profile));
		assert!(inside("c:/users/alice/x", profile));
		assert!(!inside("C:\\Users\\Alice", profile));
		assert!(!inside("C:\\Users\\Alice2\\x", profile));
		assert!(!inside("C:\\Users\\Alice\\..\\Public\\x", profile));
		assert!(!inside("D:\\sites\\hermes", profile));
		assert!(!inside("C:\\anything", ""));
	}
}
