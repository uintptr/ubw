# Unofficial Bitwarden CLI

An unofficial Bitwarden CLI client with an SSH agent, Firefox biometric unlock
and an xsecurelock screen unlocker.

## Installation

### Quick Install (Linux/macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/uintptr/ubw/main/scripts/install.sh | bash
```

This installs both `ubw` and `ubwmoz` to `~/.local/bin`.

To upgrade to the latest release from then on:

```sh
ubw upgrade           # --check only says whether there is a newer version
```

The agent picks up the new `ubw` within a few seconds, and Firefox picks up the
new `ubwmoz` when it's restarted. Versions before 0.8.0 don't have the command:
run the install script again instead.

### From Source

```sh
cargo install --git https://github.com/uintptr/ubw ubw
cargo install --git https://github.com/uintptr/ubw ubw-moz
```

Run these again to upgrade: `ubw upgrade` leaves what cargo installed alone.

## Getting Started

Log in once. The email and server URL can also come from `UBW_EMAIL` and
`UBW_SERVER_URL`, and are remembered for next time:

```sh
ubw auth -e email@example.com -s https://bw.example.com
```

The session is held by the `ubw` agent, which starts in the background on the
first command. The password itself isn't kept anywhere: the agent renews the
session without it. If the agent was restarted, the next command asks for the
password again, as it does after 30 days without using `ubw`, or once the
password was changed. `ubw logout` makes the agent forget the session and the SSH
keys it used, and `ubw agent --stop` stops it.

If several commands are asking for the password, give it to one of them: the
others notice within a second and carry on. One where you already started typing
waits for Enter first.

Accounts with V2 encryption (Vaultwarden 1.38.0 and later) work, and so does
either key derivation function, PBKDF2 or Argon2id.

## Agent

What the agent holds is encrypted with a key that never gets written to swap: in
the kernel's keyring on Linux, in the Secure Enclave on macOS. Where Linux
doesn't allow keyrings, as in most containers, it says so in its log and keeps
everything in plain memory. Your other processes can't read the agent's memory,
but they can ask it for the session, which opens the vault.

The agent forgets everything when the computer was suspended, once it wakes up.
Hibernation writes all of the memory to disk before that, the kernel's keyring
included. Encrypt your swap if you hibernate, or log out first: the `xss-lock`
command below does, before the computer goes to sleep.

More settings go in `~/.config/ubw/agent.json` on Linux, or
`~/Library/Application Support/ubw/agent.json` on macOS. All are optional, and
read when the agent starts, so run `ubw agent --stop` after a change:

```json
{
  "forget_after_minutes": 720,
  "forget_on_suspend": true,
  "confirm_ssh": "forwarded",
  "confirm_ssh_keys": ["work"]
}
```

- `forget_after_minutes`: log out this long after the password was given, however
  much `ubw` is used. It doesn't by default.
- `forget_on_suspend`: `false` to stay logged in.
- `confirm_ssh`: which SSH signatures to ask about first. `forwarded`, the
  default, is those a server asks for when connected to it with agent forwarding
  (`ssh -A`). The others are `always` and `never`.
- `confirm_ssh_keys`: keys to always ask about, by name or SHA256 fingerprint.
  `ubw ssh-keys` warns about one that isn't in the vault.

The question comes from `pinentry` on Linux, which has to be installed, and from
a dialog on macOS. It shows on the display that `ssh` was started on, or else the
agent; without one, the answer is no. So it is when there's no answer within a
minute. After a no to a server, it isn't asked about again for 5 minutes. Telling
forwarded connections apart takes OpenSSH 8.9 or later on the computer the agent
runs on.

To also log out when the screen locks, have your locker run `ubw logout`. With
`-l`, the computer only goes to sleep once that's done:

```sh
xss-lock -l -- sh -c 'ubw logout; xsecurelock'
```

## Vault

```sh
ubw ciphers [filter]   # items whose name contains filter, with their TOTP codes
ubw cipher -i <id>     # a single item
ubw logins             # login ids and usernames
ubw password -i <id>   # a login's password, with no trailing newline
ubw totp -i <id>       # a login's current TOTP code
```

Only personal items can be read. Those of an organization are listed as
`<unable to decrypt>`.

### Notes

Secure notes are a place for other programs to keep their secrets:

```sh
ubw notes                         # names
ubw notes show backup/passphrase  # a note's text
ubw notes show backup/            # the text of all notes in the folder backup
ubw notes create backup/other     # stores what's on stdin
```

The part before the last `/` is the folder, and `create` creates it if it's
missing. So `a/b/c` is the note `c` in the folder `a/b`, which Bitwarden clients
show as `b` inside `a` once there's a folder `a` too. A name without a `/` is a
note in no folder. Moving or renaming a note or its folder in the web vault
changes its name here, like moving a file.

Bitwarden doesn't protect which folder an item is in from the server: one that was
broken into could swap the folders of `prod/db` and `test/db`, so that each name
gets you the other's text. On an account with V2 encryption, names that are unique
across folders, such as `prod/prod-db`, prevent that, as a note's own name and its
text are sealed together. On an older account they aren't, and the server could
swap the names as well.

> [!IMPORTANT]
> Version 0.10.0 doesn't know about folders, so it can't find notes stored this
> way. If several machines share a vault, upgrade all of them before one creates a
> note.

A note's text is printed exactly as it's stored. When showing all notes in a
folder, each one also ends with a newline.

Archive a note to have `show` leave it out. Its name can then be used for a new
one.

Redirect a file to `create` rather than pasting a long line: terminals cut those,
so it refuses them.

For example, [fit](https://github.com/uintptr/fit) can keep the keys of encrypted
git repositories in the vault:

```sh
git config --global fit.readCommand "ubw notes show fit/"
git config --global fit.saveCommand "ubw notes create"
```

It stores them in the folder `fit`.

## SSH Agent

Set the socket path for the SSH agent:

```sh
SSH_AUTH_SOCK=$HOME/.local/share/ubw/ubw.sock                     # Linux
SSH_AUTH_SOCK="$HOME/Library/Application Support/ubw/ubw.sock"    # macOS
```

Ed25519, ECDSA (P-256, P-384 and P-521) and RSA keys (2048 bits or more) are
supported. RSA keys sign with `rsa-sha2-256` or `rsa-sha2-512`; legacy SHA-1
`ssh-rsa` signatures are refused. Keys of any other type are not offered to
clients.

Create a key in the vault, with the same defaults as OpenSSH's `ssh-keygen`.
The public key is printed, ready for `authorized_keys` or a forge:

```sh
ubw ssh-keys create github                # ECDSA, P-384, like ssh-keygen
ubw ssh-keys create github -b 521         # ECDSA, 256, 384 or 521 bits
ubw ssh-keys create github -t rsa         # RSA, 3072 bits
ubw ssh-keys create github -t rsa -b 4096 # RSA, 2048 to 8192 bits
ubw ssh-keys create github -t ed25519
```

List the keys in the vault, as `authorized_keys` lines. Archiving a key in the
vault retires it: the agent no longer offers it or signs with it, and it's
listed only with `--archived`:

```sh
ubw ssh-keys              # the keys the agent offers
ubw ssh-keys --archived   # the archived ones
```

## Firefox Biometric Unlock

`ubwmoz` takes the place of the Bitwarden desktop app, so the Bitwarden Firefox
extension can unlock with the key the agent already holds. Register it with
Firefox, then turn on "Unlock with biometrics" in the extension's settings:

```sh
ubwmoz install     # ubwmoz uninstall to remove it
```

macOS asks for Touch ID first. Linux has no prompt: the extension unlocks
whenever the agent is logged in.

## xsecurelock Authenticator (Linux x86_64)

Unlock the screen with the vault password, which also logs the agent back in.
Configure xsecurelock to use ubw for authentication:

```sh
export XSECURELOCK_AUTH=/path/to/auth_xss_ubw
```

Create the authenticator script:

```sh
#!/bin/sh
ubw x-secure-lock --email email@example.com --server-url https://bw.example.com
```
