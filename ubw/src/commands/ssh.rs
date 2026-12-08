use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use log::error;
use rsa::rand_core::OsRng;
use ssh_agent_lib::ssh_key::{
    Algorithm, HashAlg, LineEnding, PrivateKey,
    private::{KeypairData, RsaKeypair},
};
use ubitwarden::{
    api::BwApi,
    api_types::{BwCipher, BwCipherData, BwNewSshKeyCipher},
    session::BwSession,
};
use ubitwarden_agent::agent::UBWAgent;
use zeroize::Zeroizing;

use crate::{
    commands::auth::login_from_cache,
    common::{UNREADABLE, decrypt_field},
};

/// RSA key size when `--bits` isn't given.
const DEFAULT_RSA_BITS: u16 = 4096;

#[derive(Args)]
pub struct SshKeysArgs {
    #[command(subcommand)]
    pub command: Option<SshKeysCommand>,
}

#[derive(Subcommand)]
pub enum SshKeysCommand {
    /// List the SSH keys in the vault (the default)
    List,
    /// Generate a new SSH key and store it in the vault
    Create(CreateArgs),
}

#[derive(Args)]
pub struct CreateArgs {
    /// Name of the new vault item
    pub name: String,

    /// Key algorithm
    #[arg(short = 't', long = "type", value_enum, default_value_t = KeyType::Rsa)]
    pub key_type: KeyType,

    /// RSA key size in bits [default: 4096]
    #[arg(short, long, value_parser = clap::value_parser!(u16).range(2048..=8192))]
    pub bits: Option<u16>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyType {
    Rsa,
    Ed25519,
}

/// What to generate, once the arguments are known to make sense together.
#[derive(Debug, PartialEq, Eq)]
pub enum KeySpec {
    Rsa { bits: usize },
    Ed25519,
}

impl CreateArgs {
    pub fn key_spec(&self) -> Result<KeySpec> {
        match self.key_type {
            KeyType::Rsa => Ok(KeySpec::Rsa {
                bits: usize::from(self.bits.unwrap_or(DEFAULT_RSA_BITS)),
            }),
            KeyType::Ed25519 if self.bits.is_some() => bail!("--bits only applies to RSA keys"),
            KeyType::Ed25519 => Ok(KeySpec::Ed25519),
        }
    }
}

/// Generate a key with an empty comment. The vault item's name serves as the
/// comment, and the agent matches the stored public key as text, which a
/// comment would break.
pub fn generate_key(spec: &KeySpec) -> Result<PrivateKey> {
    let key = match spec {
        KeySpec::Rsa { bits } => {
            let keypair = RsaKeypair::random(&mut OsRng, *bits).context("Failed to generate an RSA key")?;
            PrivateKey::new(KeypairData::Rsa(keypair), "")?
        }
        KeySpec::Ed25519 => PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?,
    };

    Ok(key)
}

/// A key as the vault stores it: OpenSSH private and public keys, and the
/// `SHA256:` fingerprint.
pub struct VaultKey {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub fingerprint: String,
}

impl VaultKey {
    pub fn new(key: &PrivateKey) -> Result<Self> {
        Ok(Self {
            private_key: key.to_openssh(LineEnding::LF).context("Failed to encode the private key")?,
            public_key: key.public_key().to_openssh().context("Failed to encode the public key")?,
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        })
    }
}

fn open_vault() -> Result<(BwSession, BwApi)> {
    if let Err(e) = login_from_cache() {
        bail!("Not logged in ({e})");
    }

    let mut agent = UBWAgent::client()?;

    let session = agent.session_load()?;

    let api = BwApi::new(&session.email, &session.server_url)?;

    Ok((session, api))
}

fn display_ssh_keys(session: &BwSession, keys: &[BwCipher]) {
    for c in keys {
        if let BwCipherData::Ssh(ssh) = &c.data {
            //
            // Nothing to print without the key itself, so skip this one and
            // keep going through the rest
            //
            let public_key = match decrypt_field(session, c, "public key", &ssh.public_key) {
                Ok(public_key) => public_key,
                Err(e) => {
                    error!("{e:#}");
                    continue;
                }
            };

            let name = match decrypt_field(session, c, "name", &c.name) {
                Ok(name) => name,
                Err(e) => {
                    error!("{e:#}");
                    UNREADABLE.to_string()
                }
            };

            println!("{public_key} {name}");
        }
    }
}

fn list_ssh_keys() -> Result<()> {
    let (session, api) = open_vault()?;

    let keys = api.ssh_keys(&session.auth)?;

    display_ssh_keys(&session, &keys);

    Ok(())
}

/// Read a new item back the way the agent will, so a key the server didn't
/// store intact shows up now rather than at the first `ssh`.
fn check_stored(session: &BwSession, api: &BwApi, id: &str, key: &VaultKey) -> Result<()> {
    let cipher = api.cipher(&session.auth, id)?;

    let BwCipherData::Ssh(ssh) = &cipher.data else {
        bail!("it came back as a {} item", cipher.cipher_type);
    };

    let public_key = decrypt_field(session, &cipher, "public key", &ssh.public_key)?;
    let private_key = Zeroizing::new(decrypt_field(session, &cipher, "private key", &ssh.private_key)?);

    if public_key != key.public_key || *private_key != *key.private_key {
        bail!("it doesn't hold the key we sent");
    }

    Ok(())
}

fn create_ssh_key(args: &CreateArgs) -> Result<()> {
    // Before logging in, so a bad combination fails without a password prompt.
    let spec = args.key_spec()?;

    // And before the key, so we don't generate one we can't store.
    let (session, api) = open_vault()?;

    let user_id = api.user_id(&session.auth).context("Failed to read the account's id")?;

    if let KeySpec::Rsa { bits } = spec {
        eprintln!("Generating a {bits} bit RSA key...");
    }

    let key = VaultKey::new(&generate_key(&spec)?)?;

    let cipher = BwNewSshKeyCipher::new(
        &session,
        &user_id,
        &args.name,
        &key.private_key,
        &key.public_key,
        &key.fingerprint,
    )?;

    let id = api
        .create_ssh_key(&session.auth, &cipher)
        .context("Failed to store the key in the vault")?;

    check_stored(&session, &api, &id, &key)
        .with_context(|| format!("Stored the key as item {id}, but reading it back failed"))?;

    eprintln!("Stored '{}' ({}) as item {id}", args.name, key.fingerprint);

    // The public key alone on stdout, ready for authorized_keys or a forge.
    println!("{} {}", key.public_key, args.name);

    Ok(())
}

pub fn command_ssh_keys(args: &SshKeysArgs) -> Result<()> {
    match &args.command {
        None | Some(SshKeysCommand::List) => list_ssh_keys(),
        Some(SshKeysCommand::Create(create)) => create_ssh_key(create),
    }
}

#[cfg(test)]
mod tests {
    use ssh_agent_lib::ssh_key::PublicKey;

    use super::*;

    fn create_args(key_type: KeyType, bits: Option<u16>) -> CreateArgs {
        CreateArgs {
            name: "test".into(),
            key_type,
            bits,
        }
    }

    #[test]
    fn key_spec_defaults_to_rsa_4096() -> Result<()> {
        assert_eq!(create_args(KeyType::Rsa, None).key_spec()?, KeySpec::Rsa { bits: 4096 });
        assert_eq!(
            create_args(KeyType::Rsa, Some(3072)).key_spec()?,
            KeySpec::Rsa { bits: 3072 }
        );
        assert_eq!(create_args(KeyType::Ed25519, None).key_spec()?, KeySpec::Ed25519);

        Ok(())
    }

    #[test]
    fn bits_with_ed25519_is_refused() {
        assert!(create_args(KeyType::Ed25519, Some(4096)).key_spec().is_err());
    }

    #[test]
    fn vault_key_is_stored_the_way_the_agent_reads_it() -> Result<()> {
        for (spec, algorithm) in [(KeySpec::Rsa { bits: 2048 }, "ssh-rsa"), (KeySpec::Ed25519, "ssh-ed25519")] {
            let key = VaultKey::new(&generate_key(&spec)?)?;

            // No comment, so the text matches the agent's `to_openssh()`.
            let fields: Vec<&str> = key.public_key.split(' ').collect();
            assert_eq!(fields.len(), 2, "{}", key.public_key);
            assert_eq!(fields.first(), Some(&algorithm));

            assert!(key.fingerprint.starts_with("SHA256:"), "{}", key.fingerprint);

            let private = PrivateKey::from_openssh(key.private_key.as_bytes())?;
            assert_eq!(private.public_key(), &PublicKey::from_openssh(&key.public_key)?);
            assert_eq!(private.fingerprint(HashAlg::Sha256).to_string(), key.fingerprint);
        }

        Ok(())
    }
}
