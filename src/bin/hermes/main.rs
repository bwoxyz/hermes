mod access;
mod keys;
mod site;

use std::{
	fs,
	path::{Path, PathBuf},
	process::ExitCode,
};

use clap::{Parser, Subcommand};
use hermes::{
	Error, Result, duress,
	home::{self, Home},
	keyring,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
	name = "hermes",
	version,
	about = "Publish a website as a Tor onion service"
)]
struct Cli {
	/// Directory for keys, the staged site and Tor state [default: ~/.hermes;
	/// on Windows %LOCALAPPDATA%\Hermes]
	#[arg(long, env = "HERMES_HOME", global = true)]
	home: Option<PathBuf>,

	/// Read the passphrase from the first line of this file instead of asking
	#[arg(long, global = true)]
	pass_file: Option<PathBuf>,

	#[command(subcommand)]
	cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
	/// Create the onion key and the signing key
	Init {
		/// Search for an address that starts with these characters (a-z, 2-7)
		#[arg(long, default_value = "")]
		prefix: String,
		/// Worker threads for the search [default: all cores]
		#[arg(long)]
		threads: Option<usize>,
	},
	/// Report privacy problems in a site directory without changing anything
	Check { site: PathBuf },
	/// Clean, sign and stage a site directory for publishing
	Build {
		site: PathBuf,
		/// Build command to run in the site directory first, e.g. "npm run build"
		#[arg(long, default_value = "")]
		run: String,
		/// Folder inside the site directory that the build writes, e.g. dist
		#[arg(long, default_value = "")]
		out: String,
		/// Stage the site even though the check printed warnings
		#[arg(long)]
		force: bool,
		/// Sequence number, when the previous bundle is not available
		#[arg(long)]
		seq: Option<u64>,
	},
	/// Publish over Tor until interrupted
	Serve {
		/// Path of the tor binary
		#[arg(long, default_value = "tor")]
		tor: PathBuf,
		/// Relay an app running on this computer instead of the staged site, e.g. 3000
		#[arg(long)]
		proxy: Option<String>,
		/// Use loopback TCP instead of unix sockets (always the case on Windows)
		#[arg(long)]
		tcp: bool,
	},
	/// Show the onion address, the signing key and the staged bundle
	Info,
	/// Check the signature of a manifest file
	Verify {
		manifest: PathBuf,
		/// Signing key the manifest must carry, as hex
		#[arg(long)]
		key: Option<String>,
	},
	/// Save both encrypted keys into one backup file
	Backup { file: PathBuf },
	/// Set up an empty home from a backup file
	Restore { file: PathBuf },
	/// Change the passphrase
	Passwd {
		/// Read the new passphrase from the first line of this file
		#[arg(long)]
		new_pass_file: Option<PathBuf>,
	},
	/// Take over the address of an existing Tor onion service
	Adopt {
		/// Its HiddenServiceDir, the folder holding hs_ed25519_secret_key
		tor_dir: PathBuf,
	},
	/// Write the onion key UNENCRYPTED in the layout of a Tor HiddenServiceDir
	ExportTor { dir: PathBuf },
	/// Set a passphrase that erases this home when entered in place of the real one
	Duress {
		/// Remove it instead of setting one
		#[arg(long)]
		clear: bool,
		/// Read the duress passphrase from the first line of this file
		#[arg(long)]
		duress_file: Option<PathBuf>,
	},
	/// Make an invite, or list them when no name is given. With invites, only
	/// visitors who hold an invite key can find the site
	Invite {
		/// A name to remember the invited person by
		name: Option<String>,
		/// Revoke the invite with this name instead of making one
		#[arg(long)]
		revoke: bool,
	},
	/// Set a shared phrase that every visitor's browser must send
	Phrase {
		/// Remove it instead of setting one
		#[arg(long)]
		clear: bool,
		/// Read the phrase from the first line of this file
		#[arg(long)]
		phrase_file: Option<PathBuf>,
	},
	/// Erase the keys, the staged site and the settings in this home
	Reset {
		/// Do not ask for confirmation
		#[arg(long)]
		yes: bool,
	},
}

fn main() -> ExitCode {
	let cli = Cli::parse();
	match run(&cli) {
		Ok(()) => ExitCode::SUCCESS,
		Err(e) => {
			eprintln!("hermes: {e}");
			ExitCode::FAILURE
		}
	}
}

fn run(cli: &Cli) -> Result<()> {
	match &cli.cmd {
		Cmd::Init { prefix, threads } => keys::init(cli, prefix, *threads),
		Cmd::Check { site } => site::check(site),
		Cmd::Build {
			site,
			run,
			out,
			force,
			seq,
		} => {
			let opts = site::Build {
				run,
				out,
				force: *force,
				seq: *seq,
			};
			site::build(cli, site, &opts)
		}
		Cmd::Serve { tor, proxy, tcp } => {
			let job = site::publish(cli, tor, proxy.as_deref(), *tcp);
			tokio::runtime::Runtime::new()?.block_on(job)
		}
		Cmd::Info => keys::info(cli),
		Cmd::Verify { manifest, key } => site::verify(manifest, key.as_deref()),
		Cmd::Backup { file } => keys::backup(cli, file),
		Cmd::Restore { file } => keys::restore(cli, file),
		Cmd::Passwd { new_pass_file } => keys::passwd(cli, new_pass_file.as_deref()),
		Cmd::Adopt { tor_dir } => keys::adopt(cli, tor_dir),
		Cmd::ExportTor { dir } => keys::export_tor(cli, dir),
		Cmd::Duress { clear, duress_file } => keys::duress(cli, *clear, duress_file.as_deref()),
		Cmd::Invite { name, revoke } => access::invite(cli, name.as_deref(), *revoke),
		Cmd::Phrase { clear, phrase_file } => access::phrase(cli, *clear, phrase_file.as_deref()),
		Cmd::Reset { yes } => keys::reset(cli, *yes),
	}
}

fn open_home(cli: &Cli) -> Result<Home> {
	let dir = cli.home.clone().or_else(home::default_dir);
	Home::open(&dir.ok_or_else(|| Error::bad("no home folder found; pass --home"))?)
}

/* Takes the passphrase from `file` when given; otherwise asks, twice if `confirm`. */
fn ask(file: Option<&Path>, label: &str, confirm: bool) -> Result<Zeroizing<String>> {
	if let Some(file) = file {
		let text = Zeroizing::new(fs::read_to_string(file)?);
		return Ok(Zeroizing::new(
			text.lines().next().unwrap_or("").to_string(),
		));
	}
	let pass = Zeroizing::new(rpassword::prompt_password(format!("{label}: "))?);
	if confirm {
		let again = Zeroizing::new(rpassword::prompt_password(format!("Repeat {label}: "))?);
		if *again != *pass {
			return Err(Error::bad("the passphrases do not match"));
		}
	}
	Ok(pass)
}

/*
 * Runs a step that opens keys with `pass`. If it fails because `pass` is in fact the
 * duress passphrase, the home is erased and the failure reads like any wrong guess,
 * even when part of the erase fails.
 */
fn guarded<T>(home: &Home, pass: &str, step: impl FnOnce() -> Result<T>) -> Result<T> {
	let out = step();
	if duress::tripped(home, pass, &out) {
		let _ = keyring::wipe(home);
	}
	out
}

fn passphrase(cli: &Cli, confirm: bool) -> Result<Zeroizing<String>> {
	ask(cli.pass_file.as_deref(), "Passphrase", confirm)
}
