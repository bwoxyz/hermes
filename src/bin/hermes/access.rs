use std::path::Path;

use hermes::{Result, access, keyring};

use crate::{Cli, ask, guarded, open_home, passphrase};

fn list(cli: &Cli) -> Result<()> {
	let home = open_home(cli)?;
	let pass = passphrase(cli, false)?;
	let key = guarded(&home, &pass, || keyring::sign_key(&home, &pass))?;
	let access = access::load(&home, &key)?;
	if access.invites.is_empty() {
		println!("no invites: anyone with the address can find the site");
	}
	for invite in &access.invites {
		println!("{}  {}", access::encode(&invite.public), invite.name);
	}
	let phrase = if access.phrase.is_some() {
		"set"
	} else {
		"none"
	};
	println!("phrase: {phrase}");
	Ok(())
}

pub fn invite(cli: &Cli, name: Option<&str>, revoke: bool) -> Result<()> {
	let Some(name) = name else {
		return list(cli);
	};
	let home = open_home(cli)?;
	let pass = passphrase(cli, false)?;
	let key = guarded(&home, &pass, || keyring::sign_key(&home, &pass))?;
	if revoke {
		match access::revoke(&home, &key, name)? {
			true => println!("revoked; publish again for it to take effect"),
			false => println!("no invite named {name}"),
		}
		return Ok(());
	}
	let secret = access::invite(&home, &key, name)?;
	println!("{}", secret.as_str());
	eprintln!("This is the key for {name}. Tor Browser asks for it when the address is");
	eprintln!("opened. It is shown this once and not stored: pass it on over a channel");
	eprintln!("you trust. From the next `hermes serve`, only invited visitors can find");
	eprintln!("the site.");
	Ok(())
}

pub fn phrase(cli: &Cli, clear: bool, file: Option<&Path>) -> Result<()> {
	let home = open_home(cli)?;
	let pass = passphrase(cli, false)?;
	let key = guarded(&home, &pass, || keyring::sign_key(&home, &pass))?;
	if clear {
		access::set_phrase(&home, &key, None)?;
		println!("phrase removed");
		return Ok(());
	}
	let phrase = ask(file, "Phrase visitors must enter", true)?;
	access::set_phrase(&home, &key, Some(&phrase))?;
	println!("Set. From the next `hermes serve`, browsers ask for it as a password;");
	println!("the user name can be left empty.");
	Ok(())
}
