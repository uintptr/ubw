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

The password is held by the `ubw` agent, which starts in the background on the
first command: in memory on Linux, encrypted with a Secure Enclave key on
macOS. If the agent was restarted, the next command asks for the password
again. `ubw logout` makes it forget the password, the session and the SSH keys
it used, and `ubw agent --stop` stops it.

If several commands are asking for the password, give it to one of them: the
others notice within a second and carry on. One where you already started typing
waits for Enter first.

Accounts with V2 encryption (Vaultwarden 1.38.0 and later) work, and so does
either key derivation function, PBKDF2 or Argon2id.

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
