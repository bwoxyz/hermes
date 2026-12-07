# Hermes

Publish without permission.

[日本語](README.ja.md)

Hermes publishes a website as a Tor onion service from your own computer. There is no
hosting company to ask, no domain to register, and no account to make.

Before anything goes out, Hermes strips metadata from your files, warns about anything
that would load from other sites, and signs what is left. While it is online, it serves
only those verified files, from memory.

## What it does

- **A static site, a built site, or an app.** A folder of HTML, a site you build with a
  command such as `npm run build`, or an app already running on your computer.
- **Cleans before publishing.** Removes metadata from JPEG and PNG images, and finds
  CDNs, web fonts, trackers and local paths in HTML, CSS and JavaScript.
- **Your own address.** The keys are made on your computer and kept encrypted with a
  passphrase. You can search for an address that starts with letters you choose.
- **Invite-only sites.** Give each reader an invite key; without one, Tor will not even
  find the site. Or ask for a password at the door.
- **Kill switch.** A second passphrase that, when typed, erases your keys.
- **Desktop app and command line.** Both use the same library.

## Before you rely on it

Hermes has not been audited by anyone outside the project. Do not use it yet where your
safety depends on it.

Hermes hides where the site is served from. It does not hide who you are from what you
write: your words, your photos, and the hours your computer is online can still point to
you.

## Install

Download the installer for your system from this repository's Releases.

The installers are not code-signed yet, so your system will warn you:

- **Windows:** SmartScreen says "Windows protected your PC". Choose "More info", then
  "Run anyway".
- **macOS:** Gatekeeper stops the app. Open System Settings, Privacy & Security, and
  choose "Open Anyway".
- **Linux:** the `.deb` installs `tor` as a dependency.

Check the download against `SHA256SUMS` from the same release:

```sh
sha256sum -c SHA256SUMS --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS
certutil -hashfile Hermes-windows-x64-setup.exe SHA256   # Windows, compare by eye
```

A matching checksum only shows the file arrived intact. To check that it was built by
this repository's release workflow from the tagged source, use the GitHub CLI:

```sh
gh attestation verify Hermes-linux-x64.deb --repo bwoxyz/hermes
```

## Command line

```sh
hermes init            # make your keys
hermes build ./site    # clean, sign and take in the site
hermes serve           # publish it
```

## Build from source

You need Rust 1.94 or later and tor 0.4.7 or later. On Debian or Ubuntu, also install
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev`.

```sh
cargo build --release                  # command line
cargo build --release -p hermes-gui    # desktop app
```

## Documentation

The guide, how Hermes works, and what it can and cannot protect are on the Hermes
download page, which is itself published as an onion site with Hermes.

## License

Hermes is free software under the GNU General Public License, version 3 or any later
version. See [LICENSE](LICENSE).

The Windows and macOS installers include tor from the Tor Expert Bundle, which The Tor
Project distributes under a BSD license (`gui/licenses/tor.txt`). The bundled fonts are
IBM Plex Sans and IBM Plex Mono, under the SIL Open Font License.