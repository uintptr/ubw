# Unofficial Bitwarden CLI

An unofficial Bitwarden CLI client with SSH agent support, browser integration, and more.

## Installation

### Quick Install (Linux/macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/uintptr/ubw/main/scripts/install.sh | bash
```

This installs both `ubw` and `ubwmoz` to `~/.local/bin`.

### From Source

```sh
cargo install --git https://github.com/uintptr/ubw ubw
cargo install --git https://github.com/uintptr/ubw ubw-moz
```

## Features

### SSH Agent

Set the socket path for the SSH agent:

```sh
SSH_AUTH_SOCK=$HOME/.local/share/ubw/ubw.sock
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

### macOS TouchID Support

Install the browser native messaging manifest for TouchID integration:

```sh
ubwmoz install
```

### xsecurelock Authenticator

Configure xsecurelock to use ubw for authentication:

```sh
export XSECURELOCK_AUTH=/path/to/auth_xss_ubw
```

Create the authenticator script:

```sh
#!/bin/sh
ubw x-secure-lock --email email@example.com --server-url https://bw.example.com
```
