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

1. Download the installer from the latest release and open it. It is signed and notarized, and
   starts the agent right away.

   [![Download fingerward.pkg](https://img.shields.io/github/v/release/dbeimer/fingerward?label=Download%20fingerward.pkg&style=for-the-badge)](https://github.com/dbeimer/fingerward/releases/latest)
2. The setup window opens. It checks each step and fixes it with one click:
   - **Bitwarden CLI** installed and logged in (`brew install bitwarden-cli && bw login`; the window
     shows the command).
   - **SSH uses Fingerward**: adds `IdentityAgent` to `~/.ssh/config`.
   - **Terminal and signed commits**: adds `SSH_AUTH_SOCK` to `~/.zshrc` or `~/.bash_profile`.
   - **Sign git commits** (optional): sets git to sign with the key you choose, using the public key
     directly so no key file is needed.
   - Warns if the SSH agent of the Bitwarden desktop app is on, so you can turn it off.

   Every change goes between `# fingerward` and `# /fingerward` lines, and a backup of the file is
   kept as `<file>.fingerward-backup`. Reopen the window any time from the Touch ID icon in the menu
   bar, **Set Up Fingerward…**.

   **SSH Keys…** in the same menu lists the keys Fingerward loaded from your vault: fingerprint, the
   servers each one is offered to, which one signs your git commits and when it was last used. It
   also shows whether the vault is unlocked, and locks it.

The first time, the approval window asks for your Bitwarden master password. After that, Touch ID is
enough until you reboot.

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

> Not affiliated with Bitwarden.

## Languages

The approval window, the Touch ID prompt and the error messages follow the language of your Mac.
English and Spanish are included; any other language falls back to English. To force one, set
`FINGERWARD_LANG=en` or `FINGERWARD_LANG=es` in the agent's environment. The log is always in
Spanish.

To add a language, for example French:

1. Copy `Sources/fingerward/Localization/en.lproj` to `fr.lproj`, using the
   [language code](https://developer.apple.com/documentation/xcode/choosing-localization-regions-and-scripts)
   of the new language as the folder name.
2. Translate the right-hand side of each line in `fr.lproj/Localizable.strings`. The left-hand side
   is the key and stays in English. Keep the placeholders (`%@`, `%1$@`, `%2$@`); you can move them
   to wherever the sentence needs them.
3. Run `./test.sh`, which checks that every language has the same keys, and look at the window with
   `FINGERWARD_LANG=fr`.

No code changes are needed: the build picks up every `.lproj` folder. The translations are installed
next to the binary as `fingerward_fingerward.bundle`; without it the agent still works, in English.

## Uninstall

```bash
fingerward-uninstall
```

Then remove the blocks between `# fingerward` and `# /fingerward` from `~/.ssh/config` and your
shell profile. Your Bitwarden vault is not touched.

## Development

Needs Swift 5.9 or later. The code is in `Sources/fingerward`: `Agent` (socket and SSH agent
protocol), `Approval` (the window and what it describes), `Vault` (keys from Bitwarden, Secure
Enclave, key per server), `Setup` (the setup window and menu bar icon) and `Localization` (one `.lproj` folder per language).

`./install.sh` builds and installs a local copy (`./install.sh uninstall` removes it), `./test.sh`
runs the end-to-end tests without Bitwarden or Touch ID, and `./pkg/build.sh` builds the signed
installer. Releases are built by GitHub Actions on every `v*` tag.

## License

MIT
