# Fingerward

A Bitwarden SSH agent for macOS with Touch ID approval, like the 1Password SSH agent but for your
Bitwarden vault.

Fingerward loads your SSH keys from Bitwarden, keeps them only in memory, and asks for your
fingerprint in a native window before every signature: `git push`, `ssh`, or a signed `git commit`.
No key files in `~/.ssh`, no agent that signs silently.

<p align="center">
  <img src="docs/touch-id.png" width="400" alt="Fingerward asking for Touch ID before an app can use an SSH key">
  <img src="docs/touch-id-details.png" width="400" alt="The same window expanded, showing the command, folder, server and process chain">
</p>

## Install

1. Install the Bitwarden CLI and log in. Fingerward reads your SSH keys through it:
   ```bash
   brew install bitwarden-cli && bw login
   ```
2. Download the installer from the latest release and open it. It is signed and notarized, and
   starts the agent right away.

   [![Download fingerward.pkg](https://img.shields.io/github/v/release/dbeimer/fingerward?label=Download%20fingerward.pkg&style=for-the-badge)](https://github.com/dbeimer/fingerward/releases/latest)
3. Point SSH and git at the agent:
   ```
   # ~/.ssh/config
   Host *
     IdentityAgent ~/.ssh/fingerward.sock

   # ~/.zshrc
   export SSH_AUTH_SOCK="$HOME/.ssh/fingerward.sock"
   ```

The first time, the window asks for your Bitwarden master password. After that, Touch ID is enough
until you reboot.

For signed commits, use the public key directly so no key file is needed:

```bash
git config --global gpg.format ssh
git config --global user.signingkey "key::ssh-ed25519 AAAA..."
git config --global commit.gpgsign true
```

If you use the SSH agent built into the Bitwarden desktop app, turn it off, so nothing can sign
without going through Fingerward.

Requires macOS 13 or later with Touch ID. Only Ed25519 keys without a passphrase are supported for
now; other keys in the vault are skipped.

## How it works

```
git / ssh ─► ~/.ssh/fingerward.sock ─► approval window + Touch ID ─► signs with the key in memory
                                         │
                                         └─ vault locked: Touch ID (Secure Enclave), or the
                                            master password after a reboot
```

- **Keys only in Bitwarden.** No private key files in `~/.ssh`. Keys are read with `bw` on unlock,
  then `bw` is locked again.
- **The window shows what you are approving:** which app is asking, which key will be used and, for
  git commits, the commit being signed.
- **Touch ID unlock.** The keys are kept encrypted with a Secure Enclave key that requires an
  enrolled fingerprint. After a reboot, or if your fingerprints change, the master password is
  required again.
- **Key per server.** Add a custom field `hosts` to an SSH key item in Bitwarden (`github.com`,
  `203.0.113.10, *.example.com`). That server is only offered the matching keys.
- **Locks with your Mac.** Private keys are wiped from memory on screen lock and sleep.

Files: `~/.ssh/fingerward.{sock,keys.json,vault,enclave}` and the log in
`~/Library/Logs/fingerward.log`.

> Not affiliated with Bitwarden. The approval window is currently in Spanish.

## Uninstall

```bash
fingerward-uninstall
```

Then remove `IdentityAgent` and `SSH_AUTH_SOCK` from your SSH config and shell profile. Your
Bitwarden vault is not touched.

## Development

Needs Swift 5.9 or later. `./install.sh` builds and installs a local copy (`./install.sh uninstall`
removes it), `./test.sh` runs the end-to-end tests without Bitwarden or Touch ID, and
`./pkg/build.sh` builds the signed installer. Releases are built by GitHub Actions on every `v*` tag.

## License

MIT
