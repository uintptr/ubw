use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use log::{error, info};
use rsa::rand_core::OsRng;
use ssh_agent_lib::ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey,
    private::{KeypairData, RsaKeypair},
};
use ubitwarden::{
    api::BwApi,
    api_types::{BwCipher, BwNewSshKeyCipher},
    item::BwField,
    session::BwSession,
};
use zeroize::Zeroizing;

use crate::{
    commands::{
        agent::{client::connect, config::AgentConfig},
        auth::{login, login_from_cache},
    },
    common::{display_name, read_field},
};

// The defaults are OpenSSH's ssh-keygen's: ECDSA on P-384 since December
// 2026 (Ed25519 before), and 3072 bit RSA.

/// RSA key size when `--bits` isn't given.
const DEFAULT_RSA_BITS: u16 = 3072;

const RSA_BITS: std::ops::RangeInclusive<u16> = 2048..=8192;

/// ECDSA curve when `--bits` isn't given.
const DEFAULT_ECDSA_BITS: u16 = 384;

#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct SshKeysArgs {
    #[command(subcommand)]
    pub command: Option<SshKeysCommand>,

    /// `list`'s arguments, for when no subcommand is given
    #[command(flatten)]
    pub list: ListArgs,
}

#[derive(Subcommand)]
pub enum SshKeysCommand {
    /// List the SSH keys in the vault (the default)
    List(ListArgs),
    /// Generate a new SSH key and store it in the vault
    Create(CreateArgs),
}

#[derive(Args)]
pub struct ListArgs {
    /// List the archived keys instead, which the agent doesn't offer
    #[arg(long)]
    pub archived: bool,
}

#[derive(Args)]
pub struct CreateArgs {
    /// Name of the new vault item
    pub name: String,

    /// Key algorithm
    #[arg(short = 't', long = "type", value_enum, default_value_t = KeyType::Ecdsa)]
    pub key_type: KeyType,

    /// Key size in bits: ECDSA 256, 384 or 521 [default: 384], RSA 2048 to
    /// 8192 [default: 3072]
    #[arg(short, long)]
    pub bits: Option<u16>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyType {
    Rsa,
    Ecdsa,
    Ed25519,
}

/// What to generate, once the arguments are known to make sense together.
#[derive(Debug, PartialEq, Eq)]
pub enum KeySpec {
    Rsa { bits: usize },
    Ecdsa { curve: EcdsaCurve },
    Ed25519,
}

impl CreateArgs {
    pub fn key_spec(&self) -> Result<KeySpec> {
        match self.key_type {
            KeyType::Rsa => {
                let bits = self.bits.unwrap_or(DEFAULT_RSA_BITS);

                if !RSA_BITS.contains(&bits) {
                    bail!(
                        "RSA keys are {} to {} bits, not {bits}",
                        RSA_BITS.start(),
                        RSA_BITS.end()
                    );
                }

                Ok(KeySpec::Rsa {
                    bits: usize::from(bits),
                })
            }
            KeyType::Ecdsa => {
                let curve = match self.bits.unwrap_or(DEFAULT_ECDSA_BITS) {
                    256 => EcdsaCurve::NistP256,
                    384 => EcdsaCurve::NistP384,
                    521 => EcdsaCurve::NistP521,
                    bits => bail!("ECDSA keys are 256, 384 or 521 bits, not {bits}"),
                };

                Ok(KeySpec::Ecdsa { curve })
            }
            KeyType::Ed25519 if self.bits.is_some() => bail!("Ed25519 keys have a fixed size, --bits doesn't apply"),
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
        KeySpec::Ecdsa { curve } => PrivateKey::random(&mut OsRng, Algorithm::Ecdsa { curve: *curve })?,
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

    let mut agent = connect()?;

    let session = agent.session_load()?;

    let api = BwApi::new(&session.email, &session.server_url)?;

    Ok((session, api))
}

fn display_ssh_keys(session: &BwSession, keys: &[BwCipher]) {
    for c in keys {
        //
        // Nothing to print without the key itself, so skip this one and
        // keep going through the rest
        //
        let public_key = match read_field(session, c, BwField::PublicKey) {
            Ok(Some(public_key)) => public_key,
            Ok(None) => continue,
            Err(e) => {
                error!("{e:#}");
                continue;
            }
        };

        println!("{} {}", *public_key, *display_name(session, c));
    }
}

fn list_ssh_keys(args: &ListArgs) -> Result<()> {
    let (session, api) = open_vault()?;

    let mut keys = api.ssh_keys(&session.auth)?;
    keys.retain(|c| c.archived() == args.archived);

    display_ssh_keys(&session, &keys);

    // Archived ones aren't used, so not asked about either
    if !args.archived {
        warn_unknown_keys(&session, &keys);
    }

    Ok(())
}

/// Tell about the agent's settings that name keys which aren't there.
fn warn_unknown_keys(session: &BwSession, keys: &[BwCipher]) {
    let config = match AgentConfig::load() {
        Ok(config) => config,
        Err(e) => {
            error!("{e:#}");
            return;
        }
    };

    let mut known = HashSet::new();

    for key in keys {
        if let Ok(Some(name)) = session.read(key, BwField::Name) {
            known.insert(name.to_string());
        }

        if let Ok(Some(public_key)) = session.read(key, BwField::PublicKey)
            && let Ok(public_key) = PublicKey::from_openssh(public_key.trim())
        {
            known.insert(public_key.fingerprint(HashAlg::Sha256).to_string());
        }
    }

    for warning in config.unknown_keys(&known) {
        eprintln!("Warning: {warning}");
    }
}

/// Read a new item back the way the agent will, so a key the server didn't
/// store intact shows up now rather than at the first `ssh`.
fn check_stored(session: &BwSession, api: &BwApi, id: &str, key: &VaultKey) -> Result<()> {
    let cipher = api.cipher(&session.auth, id)?;

    let public_key = read_field(session, &cipher, BwField::PublicKey)?;
    let private_key = read_field(session, &cipher, BwField::PrivateKey)?;

    let (Some(public_key), Some(private_key)) = (public_key, private_key) else {
        bail!("it came back as a {} item without a key", cipher.cipher_type);
    };

    if *public_key != key.public_key || *private_key != *key.private_key {
        bail!("it doesn't hold the key we sent");
    }

    Ok(())
}

fn create_ssh_key(args: &CreateArgs) -> Result<()> {
    // Before logging in, so a bad combination fails without a password prompt.
    let spec = args.key_spec()?;

    // And before the key, so we don't generate one we can't store.
    let (mut session, api) = open_vault()?;

    let account = api
        .account_info(&session.auth)
        .context("Failed to read the account's profile")?;

    // Nobody could open an item encrypted with a key the account no longer has,
    // and reading it back with that same key wouldn't tell.
    if !account.has_key_of(&session.auth) {
        info!("the account's key changed since we logged in, logging in again");

        // It takes the password: only that opens the new key. To the same
        // account, which isn't always the last one that `ubw auth` was for.
        session = login(&session.email, &session.server_url, true)
            .context("The account's key or password changed, and logging in again failed")?
            .session_load()?;
    }

    if let KeySpec::Rsa { bits } = spec {
        eprintln!("Generating a {bits} bit RSA key...");
    }

    let key = VaultKey::new(&generate_key(&spec)?)?;

    let cipher = BwNewSshKeyCipher::new(
        &session,
        &account.id,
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
        None => list_ssh_keys(&args.list),
        Some(SshKeysCommand::List(list)) => list_ssh_keys(list),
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

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        create: CreateArgs,
    }

    fn parse(args: &[&str]) -> Result<KeySpec> {
        let cli = <Cli as clap::Parser>::try_parse_from(std::iter::once("create").chain(args.iter().copied()))?;
        cli.create.key_spec()
    }

    #[test]
    fn defaults_are_ssh_keygens() -> Result<()> {
        assert_eq!(
            parse(&["name"])?,
            KeySpec::Ecdsa {
                curve: EcdsaCurve::NistP384
            }
        );
        assert_eq!(parse(&["name", "-t", "rsa"])?, KeySpec::Rsa { bits: 3072 });
        assert_eq!(parse(&["name", "-t", "ed25519"])?, KeySpec::Ed25519);

        // ssh-keygen -b 4096 without -t is refused too: ECDSA has no such size.
        assert!(parse(&["name", "-b", "4096"]).is_err());

        Ok(())
    }

    #[test]
    fn key_spec_takes_the_size_given() -> Result<()> {
        assert_eq!(create_args(KeyType::Rsa, None).key_spec()?, KeySpec::Rsa { bits: 3072 });
        assert_eq!(
            create_args(KeyType::Rsa, Some(4096)).key_spec()?,
            KeySpec::Rsa { bits: 4096 }
        );
        assert_eq!(create_args(KeyType::Ed25519, None).key_spec()?, KeySpec::Ed25519);

        Ok(())
    }

    #[test]
    fn ecdsa_bits_pick_the_curve() -> Result<()> {
        for (bits, curve) in [
            (None, EcdsaCurve::NistP384),
            (Some(256), EcdsaCurve::NistP256),
            (Some(384), EcdsaCurve::NistP384),
            (Some(521), EcdsaCurve::NistP521),
        ] {
            assert_eq!(create_args(KeyType::Ecdsa, bits).key_spec()?, KeySpec::Ecdsa { curve });
        }

        Ok(())
    }

    #[test]
    fn sizes_a_key_type_doesnt_have_are_refused() {
        for (key_type, bits) in [
            (KeyType::Rsa, 1024),
            (KeyType::Rsa, 2047),
            (KeyType::Rsa, 8193),
            (KeyType::Ecdsa, 512),
            (KeyType::Ecdsa, 4096),
        ] {
            assert!(create_args(key_type, Some(bits)).key_spec().is_err(), "{bits} bits");
        }
    }

    #[test]
    fn bits_with_ed25519_is_refused() {
        assert!(create_args(KeyType::Ed25519, Some(4096)).key_spec().is_err());
    }

    #[test]
    fn vault_key_is_stored_the_way_the_agent_reads_it() -> Result<()> {
        for (spec, algorithm) in [
            (KeySpec::Rsa { bits: 2048 }, "ssh-rsa"),
            (
                KeySpec::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
                "ecdsa-sha2-nistp384",
            ),
            (KeySpec::Ed25519, "ssh-ed25519"),
        ] {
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

    #[derive(clap::Parser)]
    struct SshKeysCli {
        #[command(flatten)]
        ssh_keys: SshKeysArgs,
    }

    /// Whether `ssh-keys <args>` lists the archived keys.
    fn lists_archived(args: &[&str]) -> Result<bool> {
        let cli =
            <SshKeysCli as clap::Parser>::try_parse_from(std::iter::once("ssh-keys").chain(args.iter().copied()))?;

        match cli.ssh_keys.command {
            None => Ok(cli.ssh_keys.list.archived),
            Some(SshKeysCommand::List(list)) => Ok(list.archived),
            Some(SshKeysCommand::Create(_)) => bail!("parsed as create"),
        }
    }

    #[test]
    fn archived_keys_are_listed_only_when_asked() -> Result<()> {
        assert!(!lists_archived(&[])?);
        assert!(!lists_archived(&["list"])?);
        assert!(lists_archived(&["--archived"])?);
        assert!(lists_archived(&["list", "--archived"])?);

        // It's a listing option, not one for create.
        assert!(lists_archived(&["--archived", "create", "github"]).is_err());
        assert!(lists_archived(&["create", "github", "--archived"]).is_err());

        Ok(())
    }
}
