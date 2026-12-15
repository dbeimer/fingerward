# Fingerward

Touch ID approval for SSH keys stored in your Bitwarden vault, on macOS.

Fingerward is an SSH agent. It loads your SSH keys from Bitwarden with the `bw` CLI, keeps them only
in memory, and asks for your fingerprint in a native window before every signature: `git push`,
`ssh`, or a signed `git commit`.

<p align="center">
  <img src="docs/touch-id.png" width="400" alt="Fingerward asking for Touch ID before an app can use an SSH key">
  <img src="docs/touch-id-details.png" width="400" alt="The same window expanded, showing the command, folder, server and process chain">
</p>

```
git / ssh ─► ~/.ssh/fingerward.sock ─► approval window + Touch ID ─► signs with the key in memory
                                         │
                                         └─ vault locked: Touch ID (Secure Enclave), or the
                                            master password after a reboot
```

> Not affiliated with Bitwarden. The approval window is currently in Spanish.

## Features

- **Keys only in Bitwarden.** No private key files in `~/.ssh`. Keys are read with `bw` on unlock,
  then `bw` is locked again.
- **Native approval window** that shows which app is asking, which key will be used and, for git
  commits, the commit being signed. The commit content is checked against the hash in the signature
  request before it is shown.
- **Touch ID unlock.** After you unlock once with the master password, the keys are kept encrypted
  with a Secure Enclave key that requires an enrolled fingerprint. After a screen lock, Touch ID is
  enough. After a reboot, or if your fingerprints change, the master password is required again.
- **Key per server.** Add a custom field `hosts` to an SSH key item in Bitwarden (`github.com`,
  `203.0.113.10, *.example.com`). That server is only offered the matching keys.
- **Locks with your Mac.** Private keys are wiped from memory on screen lock and sleep.
- "Remember for this app until lock", like 1Password.

Only Ed25519 keys without a passphrase are supported for now. Other key types in the vault are skipped.

## Requirements

- macOS 13 or later with Touch ID, and Swift 5.9 or later to build
- The Bitwarden CLI, logged in: `brew install bitwarden-cli && bw login`

## Install

```bash
./install.sh
```

Or build a signed, notarized installer with `./pkg/build.sh` (needs Developer ID certificates and a
`notarytool` profile named `notarytool`). The `.pkg` installs `/usr/local/bin/fingerward` and a
LaunchAgent in `/Library/LaunchAgents`, and starts the agent for the current user.

Then point SSH and git at the agent:

```
# ~/.ssh/config
Host *
  IdentityAgent ~/.ssh/fingerward.sock

# ~/.zshrc
export SSH_AUTH_SOCK="$HOME/.ssh/fingerward.sock"
```

For signed commits, use the public key directly so no key file is needed:

```bash
git config --global gpg.format ssh
git config --global user.signingkey "key::ssh-ed25519 AAAA..."
git config --global commit.gpgsign true
```

If you use the SSH agent built into the Bitwarden desktop app, turn it off, so nothing can sign
without going through Fingerward.

## Files

| Path | Contents |
|---|---|
| `~/.ssh/fingerward.sock` | Agent socket |
| `~/.ssh/fingerward.keys.json` | Public keys and `hosts` rules, to list keys while locked |
| `~/.ssh/fingerward.vault` | Private keys, encrypted for Touch ID unlock |
| `~/.ssh/fingerward.enclave` | Reference to the Secure Enclave key that decrypts the vault file |
| `~/Library/Logs/fingerward.log` | Log |

## Test

```bash
./test.sh
```

Runs the debug build end to end without Bitwarden or Touch ID: `FINGERWARD_TEST_KEYS` loads keys from
files and `FINGERWARD_TEST_APPROVE` answers the window. The release build ignores both.

## Uninstall

```bash
./install.sh uninstall     # installed with install.sh
fingerward-uninstall       # installed with the .pkg
```

Then remove `IdentityAgent` and `SSH_AUTH_SOCK` from your SSH config and shell profile.

## License

MIT
