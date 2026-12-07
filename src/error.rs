use std::{fmt, io};

#[derive(Debug)]
pub enum Error {
	Io(io::Error),
	Bad(String),
	Auth,
	Sig,
	Tor(String),
	HasKeys,
	WeakPass,
	DuressShort,
	DuressSame,
	InviteTaken(String),
	InviteLimit,
	NotBackup,
	NotTorKey,
	NoProgram(String),
	BuildFailed(String),
	NoUpstream(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
	pub fn bad(msg: impl Into<String>) -> Error {
		Error::Bad(msg.into())
	}
}

impl fmt::Display for Error {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Error::Io(e) => write!(f, "{e}"),
			Error::Bad(msg) => write!(f, "{msg}"),
			Error::Auth => write!(f, "wrong passphrase or damaged key file"),
			Error::Sig => write!(f, "signature or content hash does not match"),
			Error::Tor(msg) => write!(f, "tor: {msg}"),
			Error::HasKeys => write!(f, "this home already has keys; refusing to overwrite them"),
			Error::WeakPass => write!(f, "passphrase needs at least 8 characters"),
			Error::DuressShort => write!(
				f,
				"duress passphrase needs at least {} characters",
				crate::duress::MIN_LEN
			),
			Error::DuressSame => write!(f, "duress passphrase must differ from the real one"),
			Error::InviteTaken(name) => write!(f, "there already is an invite named {name}"),
			Error::InviteLimit => write!(f, "at most {} invites", crate::access::MAX_INVITES),
			Error::NotBackup => write!(f, "not a hermes backup file, or it is damaged"),
			Error::NotTorKey => write!(f, "no Tor v3 onion key (hs_ed25519_secret_key) there"),
			Error::NoProgram(name) => write!(f, "build program `{name}` not found"),
			Error::BuildFailed(log) => write!(f, "build command failed:\n{log}"),
			Error::NoUpstream(at) => {
				write!(f, "nothing is listening on {at}; start the app first")
			}
		}
	}
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
	fn from(e: io::Error) -> Error {
		Error::Io(e)
	}
}
