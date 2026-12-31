use std::collections::{HashMap, HashSet};
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rsa::pkcs1v15;
// ssh-key implements signature 2's traits, as rsa does; the `signature`
// crate below is 3, for ed25519-dalek.
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer as _, Verifier as _};
use signature::Signer;
use ssh_agent_lib::ssh_encoding::{Decode, Encode, Reader, pem};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::sha2::{Sha256, Sha512};
use ssh_agent_lib::{
    proto::{Extension, Identity, RSA_SHA2_256, RSA_SHA2_512, Request, Response, SignRequest},
    ssh_key::{
        Algorithm, HashAlg, Mpint, PrivateKey, PublicKey, Signature,
        private::{EcdsaKeypair, KeypairData, RsaKeypair},
        public::EcdsaPublicKey,
    },
};
use ubitwarden::api::BwApi;
use ubitwarden::api_types::BwCipher;
use ubitwarden::item::BwField;
use ubitwarden::session::BwSession;
use zeroize::Zeroizing;

use log::{error, info, warn};
use ubitwarden_agent::agent::UBWAgent;

use crate::commands::agent::config::{AgentConfig, ConfirmSsh};
use crate::commands::agent::secrets::{Secrets, SshKey};
use crate::commands::agent::{ShutdownReason, confirm, peer, signal_shutdown};
use crate::common::UBW_DATA_DIR;

const SOCK_PREFIX: &str = env!("CARGO_PKG_NAME");

/// The largest agent message we're willing to allocate for. OpenSSH caps
/// messages at 256KiB, so anything past that is a bogus length prefix.
const MAX_MESSAGE_LEN: usize = 256 * 1024;

/// The smallest RSA modulus we sign with. NIST has disallowed anything smaller
/// for new signatures since 2014.
const RSA_MIN_BITS: usize = 2048;

/// How long a no to a server lasts. It can connect again as often as it likes.
const REFUSED_FOR: Duration = Duration::from_mins(5);

/// What every connection shares.
#[derive(Clone)]
struct Shared {
    /// Has the decrypted keys that were used.
    secrets: Secrets,
    config: Arc<AgentConfig>,
    /// What we already warned about, so each `ssh` run doesn't log it again.
    warned: Arc<Mutex<HashSet<String>>>,
    /// When the user last said no to a server, by its host key. Locked while
    /// asking: that's one question at a time, and an answer the ones waiting get
    /// to see.
    refused: Arc<Mutex<HashMap<Option<String>, Instant>>>,
    /// Asks the user a yes or no question, about what a process wants.
    ask: fn(&str, Option<i32>) -> Result<bool>,
}

/// The names of the vault's items that have this key.
fn names_of(items: &[(KeyData, Option<String>)], key: &KeyData) -> Vec<Option<String>> {
    items
        .iter()
        .filter(|(item_key, _)| item_key == key)
        .map(|(_, name)| name.clone())
        .collect()
}

/// Where the requests of a connection come from.
#[derive(Debug, PartialEq, Eq)]
enum Origin {
    Local,
    /// A server, over an `ssh` with agent forwarding. Has the fingerprint of
    /// the server's host key, if we could tell.
    Forwarded(Option<String>),
}

struct BwSshAgent {
    shared: Shared,
    origin: Origin,
    /// The process at the other end. For a server's requests, that's the `ssh`
    /// which is connected to it.
    pid: Option<i32>,
    /// The user said no to this connection, once is enough.
    denied: bool,
}

/// Where a `session-bind@openssh.com` says the connection's requests come from.
///
/// `ssh` sends one before anything a server has a say in, so what it says about
/// forwarding holds. Its signature is there to prove which server it is to an
/// agent that restricts keys to some of them, which we don't.
fn read_session_bind(details: &[u8]) -> Result<Origin> {
    let reader = &mut &*details;

    let host_key = Vec::<u8>::decode(reader).context("no host key")?;
    let _session_id = Vec::<u8>::decode(reader).context("no session identifier")?;
    let _signature = Vec::<u8>::decode(reader).context("no signature")?;
    let forwarding = u8::decode(reader).context("no forwarding flag")?;

    if forwarding == 0 {
        return Ok(Origin::Local);
    }

    let fingerprint = PublicKey::from_bytes(&host_key)
        .ok()
        .map(|key| key.fingerprint(HashAlg::Sha256).to_string());

    Ok(Origin::Forwarded(fingerprint))
}

impl BwSshAgent {
    fn new(shared: Shared, pid: Option<i32>) -> Self {
        Self {
            shared,
            origin: Origin::Local,
            pid,
            denied: false,
        }
    }

    /// Take note of where the requests come from. Once forwarded, always
    /// forwarded: what comes next is from the server, which may well claim
    /// otherwise.
    fn bind(&mut self, details: &[u8]) -> Result<()> {
        let bound = read_session_bind(details);

        if self.origin == Origin::Local {
            // One we can't read may have said so
            self.origin = bound.as_ref().map_or(Origin::Forwarded(None), |origin| match origin {
                Origin::Local => Origin::Local,
                Origin::Forwarded(server) => Origin::Forwarded(server.clone()),
            });
        }

        info!("session-bind: requests are {:?}", self.origin);

        bound.map(|_| ())
    }

    /// Ask the user before signing with `key`, if the settings say so.
    fn confirm(&mut self, key: &SshKey) -> Result<()> {
        let config = &self.shared.config;
        let fingerprint = key.private_key.fingerprint(HashAlg::Sha256).to_string();

        let wanted = match config.confirm_ssh {
            ConfirmSsh::Always => true,
            ConfirmSsh::Forwarded => self.origin != Origin::Local,
            ConfirmSsh::Never => false,
        };

        if !wanted && !config.lists(&key.names, &fingerprint) {
            return Ok(());
        }

        // Poisoned or not, what's in there holds
        let mut refused = self.shared.refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

        ensure!(!self.denied, "the user already said no to this connection");

        if let Origin::Forwarded(server) = &self.origin {
            ensure!(
                refused.get(server).is_none_or(|at| at.elapsed() >= REFUSED_FOR),
                "the user said no to this server less than {REFUSED_FOR:?} ago"
            );
        }

        let names: Vec<_> = key
            .names
            .iter()
            .map(|name| {
                name.as_ref()
                    .map_or_else(|| "(unreadable name)".into(), |name| format!("'{name}'"))
            })
            .collect();
        let names = names.join(", ");

        let question = match &self.origin {
            Origin::Local => format!("Use the SSH key {names}?\n\n{fingerprint}"),
            Origin::Forwarded(server) => format!(
                "A server you're connected to wants to use the SSH key {names}, through agent forwarding.\n\n\
                 Key: {fingerprint}\nServer's host key: {}",
                server.as_deref().unwrap_or("unknown")
            ),
        };

        info!("asking the user about {names}");

        // One we can't ask about is a no as well, but maybe not the next
        if (self.shared.ask)(&question, self.pid).context("Failed to ask the user")? {
            return Ok(());
        }

        self.denied = true;

        if let Origin::Forwarded(server) = &self.origin {
            refused.insert(server.clone(), Instant::now());
        }

        bail!("the user didn't allow using {names}")
    }

    /// Log a message about something, such as a public key, the first time only.
    fn warn_once(&self, about: &str, message: &str) {
        let first = match self.shared.warned.lock() {
            Ok(mut warned) => warned.insert(about.to_string()),
            // A poisoned set only costs us a repeated log line.
            Err(_) => true,
        };

        if first {
            warn!("{message}");
        }
    }

    fn find_key_remote(wanted: &KeyData) -> Result<SshKey> {
        //
        // Get keys from the server and find it
        //
        let (crypt, ssh_keys) = get_remote_keys().context("Failed to fetch SSH keys from remote server")?;

        let mut names = Vec::new();
        let mut found = None;

        for ssh_key in ssh_keys {
            let stored = match read_key_field(&crypt, &ssh_key, BwField::PublicKey) {
                Ok(public_key) => public_key.to_string(),
                Err(e) => {
                    warn!("Failed to decrypt an SSH key item's public key: {e}");
                    continue;
                }
            };

            if !holds_key(&stored, wanted) {
                continue;
            }

            //
            // Ok we have the key. The settings can name any of the items that
            // have it, so get all the names
            //
            names.push(match read_key_field(&crypt, &ssh_key, BwField::Name) {
                Ok(name) => Some(name.to_string()),
                Err(e) => {
                    warn!("Failed to decrypt the name of {stored}: {e}");
                    None
                }
            });

            if found.is_some() {
                continue;
            }

            let private_text = match read_key_field(&crypt, &ssh_key, BwField::PrivateKey) {
                Ok(private_text) => private_text,
                Err(e) => {
                    warn!("Failed to decrypt the private key of {stored}: {e}");
                    continue;
                }
            };

            let private_key = match parse_private_key(&private_text) {
                Ok(v) => v,
                Err(e) => {
                    error!("Failed to parse the private key of {stored}: {e}");
                    continue;
                }
            };

            if private_key.is_encrypted() {
                error!("The private key of {stored} has a passphrase, which isn't supported");
                continue;
            }

            // Signing with some other key would only fail later, at the server.
            if private_key.public_key().key_data() != wanted {
                error!("The private key stored with {stored} is a different key");
                continue;
            }

            found = Some(private_key);
        }

        Ok(SshKey {
            names,
            private_key: found.context("private key not found")?,
        })
    }

    /// Drop the cached keys the vault no longer has as we know them, such as one
    /// moved to the trash or archived, so a client can't keep signing with them.
    /// A renamed one goes too: the settings may say to ask about its new name.
    fn forget_changed_keys(&self, items: &[(KeyData, Option<String>)]) {
        let forgotten = self.shared.secrets.retain_ssh_keys(|public_key, names| {
            let same = PublicKey::from_openssh(public_key).is_ok_and(|key| {
                let current = names_of(items, key.key_data());
                !current.is_empty() && current == names
            });

            if !same {
                info!("forgetting {public_key}, it changed in the vault");
            }

            same
        });

        if let Err(e) = forgotten {
            warn!("Unable to forget keys ({e:#})");
        }
    }

    ////////////////////////////////////////////////////////////////////////////
    // PUBLIC
    ////////////////////////////////////////////////////////////////////////////
    pub fn find_key(&self, public_key: &PublicKey) -> Result<SshKey> {
        let pub_key_openssh = public_key
            .to_openssh()
            .context("Failed to convert public key to OpenSSH format")?;

        let secrets = &self.shared.secrets;

        //
        // is it cached ?
        //
        if let Some(key) = secrets.ssh_key(&pub_key_openssh)? {
            info!("{pub_key_openssh} was cached");
            return Ok(key);
        }

        info!("{pub_key_openssh} was not cached");

        let login = secrets.login()?;

        if let Ok(key) = Self::find_key_remote(public_key.key_data()) {
            //
            // add it to the cache for the next time around
            //
            info!("adding {pub_key_openssh} to cache");
            secrets
                .add_ssh_key(login, &pub_key_openssh, &key)
                .context("Failed to cache SSH key after remote retrieval")?;
            return Ok(key);
        }

        bail!("SSH key '{pub_key_openssh}' not found in cache or remote server");
    }
}

/// The SSH key items in the vault, still encrypted. Archived items are left
/// out: archiving a key retires it, so it's neither offered nor used to sign.
fn get_remote_keys() -> Result<(BwSession, Vec<BwCipher>)> {
    let mut agent = UBWAgent::client().context("Failed to connect to local credential cache")?;

    // Load session and fetch ciphers from Bitwarden
    let session = agent.session_load().context("Failed to load Bitwarden session from cache")?;

    // Create API client and fetch all ciphers
    let api = BwApi::new(&session.email, &session.server_url)
        .with_context(|| format!("Failed to initialize API client for {}", session.email))?;

    let mut ssh_keys = api
        .ssh_keys(&session.auth)
        .context("Failed to fetch SSH keys from Bitwarden server")?;
    ssh_keys.retain(|cipher| !cipher.archived());

    Ok((session, ssh_keys))
}

/// Read a field every SSH key item has.
fn read_key_field(crypt: &BwSession, cipher: &BwCipher, field: BwField) -> Result<Zeroizing<String>> {
    crypt
        .read(cipher, field)?
        .with_context(|| format!("item {} has no {field}", cipher.id))
}

/// Parse an OpenSSH private key, including an ECDSA key whose private value
/// OpenSSH wrote shorter than its curve's size.
///
/// OpenSSH writes that value as a minimal mpint, which comes up short for
/// about 1 in 4 P-521 keys and the odd P-256 or P-384 one. ssh-key 0.6 refuses
/// those ("length invalid") where 0.7 reads them, so until ssh-agent-lib moves
/// to 0.7 we pad the value to the curve's size ourselves.
fn parse_private_key(text: &str) -> Result<PrivateKey> {
    let error = match PrivateKey::from_openssh(text) {
        Ok(key) => return Ok(key),
        Err(e) => e,
    };

    // A key that pads to nothing new failed for another reason: say that one.
    let padded = rewrite_ecdsa_private_value(text, |value, size| {
        let mut padded = vec![0; size.saturating_sub(value.len())];
        padded.extend_from_slice(value);
        padded
    });

    match padded {
        Ok(Some(padded)) => PrivateKey::from_bytes(&padded).map_err(|_| error.into()),
        Ok(None) | Err(_) => Err(error.into()),
    }
}

/// OpenSSH wraps its private key files at 70 columns, not PEM's usual 64.
const OPENSSH_PEM_WIDTH: usize = 70;

/// Rewrite the private value of an unencrypted OpenSSH ECDSA private key with
/// `rewrite(value, curve size in bytes)`. Returns the key in binary form, or
/// None if it isn't such a key or `rewrite` left the value as it was.
fn rewrite_ecdsa_private_value(
    text: &str,
    rewrite: impl Fn(&[u8], usize) -> Vec<u8>,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    const MAGIC: &[u8; 15] = b"openssh-key-v1\0";
    // Unencrypted keys are padded to 8 bytes, with 1, 2, 3...
    const BLOCK_SIZE: usize = 8;

    let mut decoder =
        pem::Decoder::new_wrapped(text.trim().as_bytes(), OPENSSH_PEM_WIDTH).map_err(|e| anyhow!("{e}"))?;
    let label = decoder.type_label();

    // Sized up front, so it doesn't grow and leave copies of the key behind.
    let mut data = Zeroizing::new(Vec::with_capacity(text.len()));
    decoder.decode_to_end(&mut data).map_err(|e| anyhow!("{e}"))?;

    let reader = &mut data.as_slice();

    // Raw bytes, unlike the length-prefixed strings that follow.
    let mut magic = [0u8; MAGIC.len()];
    Reader::read(reader, &mut magic)?;

    if label != "OPENSSH PRIVATE KEY" || magic != *MAGIC {
        return Ok(None);
    }

    let cipher = String::decode(reader)?;
    let kdf = String::decode(reader)?;
    let _kdf_options = Vec::<u8>::decode(reader)?;
    let keys = u32::decode(reader)?;
    let _public_key = Vec::<u8>::decode(reader)?;

    // Everything up to here is kept as it is.
    let header = data
        .get(..data.len().saturating_sub(reader.remaining_len()))
        .context("OpenSSH key header")?;

    let section = Zeroizing::new(Vec::<u8>::decode(reader)?);

    if cipher != "none" || kdf != "none" || keys != 1 || !reader.is_finished() {
        return Ok(None);
    }

    let reader = &mut section.as_slice();
    let mut checkints = [0u8; 8];
    Reader::read(reader, &mut checkints)?;
    let key_type = String::decode(reader)?;
    let curve = String::decode(reader)?;

    let size = match (key_type.as_str(), curve.as_str()) {
        ("ecdsa-sha2-nistp256", "nistp256") => 32,
        ("ecdsa-sha2-nistp384", "nistp384") => 48,
        ("ecdsa-sha2-nistp521", "nistp521") => 66,
        _ => return Ok(None),
    };

    let point = Vec::<u8>::decode(reader)?;
    let value = Zeroizing::new(Vec::<u8>::decode(reader)?);
    let comment = String::decode(reader)?;
    // The rest is padding, which changes with the value's length.

    let new_value = Zeroizing::new(rewrite(&value, size));

    if new_value == value {
        return Ok(None);
    }

    let mut new_section = Zeroizing::new(Vec::with_capacity(section.len().saturating_add(size)));
    new_section.extend_from_slice(&checkints);
    key_type.encode(&mut *new_section)?;
    curve.encode(&mut *new_section)?;
    point.encode(&mut *new_section)?;
    new_value.as_slice().encode(&mut *new_section)?;
    comment.encode(&mut *new_section)?;

    for pad in 1..=u8::MAX {
        if new_section.len().is_multiple_of(BLOCK_SIZE) {
            break;
        }
        new_section.push(pad);
    }

    let mut key = Zeroizing::new(Vec::with_capacity(
        header.len().saturating_add(new_section.len()).saturating_add(4),
    ));
    key.extend_from_slice(header);
    new_section.as_slice().encode(&mut *key)?;

    Ok(Some(key))
}

/// Whether a vault item's public key is `wanted`. Compares the keys, not the
/// text, which may carry a comment or stray whitespace.
fn holds_key(stored: &str, wanted: &KeyData) -> bool {
    PublicKey::from_openssh(stored.trim()).is_ok_and(|key| key.key_data() == wanted)
}

////////////////////////////////////////////////////////////////////////////////
// KEYS
////////////////////////////////////////////////////////////////////////////////

/// Fail with the reason if `sign` can't use this kind of key, so we never offer
/// a key that would then fail to sign.
fn check_signable(key: &KeyData) -> Result<()> {
    match key {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) => Ok(()),
        KeyData::Rsa(public) => check_rsa_size(&public.n),
        other => bail!("{} keys are not supported", other.algorithm()),
    }
}

fn check_rsa_size(modulus: &Mpint) -> Result<()> {
    let bits = rsa::BigUint::try_from(modulus).context("Malformed RSA modulus")?.bits();

    if bits < RSA_MIN_BITS {
        bail!("{bits} bit RSA keys are too small, the minimum is {RSA_MIN_BITS}");
    }

    Ok(())
}

/// Sign with an ECDSA key, hashing with what its curve calls for: SHA-256,
/// SHA-384 or SHA-512 for P-256, P-384 or P-521. The nonce is derived from the
/// key and the data (RFC 6979). The signature is checked against the public
/// key before it leaves, so a stored private key that doesn't match its
/// public key, or a malformed public key, fails here rather than at the server.
fn sign_ecdsa(keypair: &EcdsaKeypair, data: &[u8]) -> Result<Signature> {
    let signature: Signature = keypair.try_sign(data).map_err(|e| anyhow!("ECDSA signing failed ({e})"))?;

    EcdsaPublicKey::from(keypair)
        .verify(data, &signature)
        .map_err(|e| {
            anyhow!("the ECDSA signature doesn't verify against the public key: either the private key isn't its pair or the public key is malformed ({e})")
        })?;

    Ok(signature)
}

/// Build the `rsa` crate's private key from the vault's.
///
/// Not `rsa::RsaPrivateKey::try_from(&RsaKeypair)`: ssh-key 0.6.7 passes `p`
/// twice instead of `p` and `q`, which `rsa` rejects, so it never succeeds.
fn rsa_private_key(keypair: &RsaKeypair) -> Result<rsa::RsaPrivateKey> {
    let uint = |value: &Mpint| rsa::BigUint::try_from(value).context("Malformed RSA key component");

    rsa::RsaPrivateKey::from_components(
        uint(&keypair.public.n)?,
        uint(&keypair.public.e)?,
        uint(&keypair.private.d)?,
        vec![uint(&keypair.private.p)?, uint(&keypair.private.q)?],
    )
    .context("Invalid RSA private key")
}

/// Sign with PKCS#1 v1.5, hashing with whatever the request's flags ask for.
fn sign_rsa(keypair: &RsaKeypair, data: &[u8], flags: u32) -> Result<Signature> {
    // OpenSSH sets one flag. Should a client set both, take the stronger hash.
    let hash = if flags & RSA_SHA2_512 != 0 {
        HashAlg::Sha512
    } else if flags & RSA_SHA2_256 != 0 {
        HashAlg::Sha256
    } else {
        // No flag means the legacy ssh-rsa algorithm, which hashes with SHA-1.
        bail!("refusing to make a SHA-1 ssh-rsa signature, the client must ask for rsa-sha2-256 or rsa-sha2-512");
    };

    check_rsa_size(&keypair.public.n)?;

    let key = rsa_private_key(keypair)?;

    // The randomized signer blinds the private key operation and the plain
    // `Signer` doesn't, which gives timing attacks more to go on
    // (RUSTSEC-2023-0071).
    let mut rng = rsa::rand_core::OsRng;

    let raw = match hash {
        HashAlg::Sha512 => pkcs1v15::SigningKey::<Sha512>::new(key).try_sign_with_rng(&mut rng, data),
        HashAlg::Sha256 => pkcs1v15::SigningKey::<Sha256>::new(key).try_sign_with_rng(&mut rng, data),
        other => bail!("unsupported RSA hash {}", other.as_str()),
    }
    .map_err(|e| anyhow!("RSA signing failed ({e})"))?;

    Signature::new(Algorithm::Rsa { hash: Some(hash) }, raw.to_vec()).context("Failed to create signature")
}

////////////////////////////////////////////////////////////////////////////////
// PROTOCOL
////////////////////////////////////////////////////////////////////////////////

impl BwSshAgent {
    fn request_identities(&self) -> Vec<Identity> {
        let (crypt, ssh_keys) = match get_remote_keys() {
            Ok(v) => v,
            Err(e) => {
                error!("Unable to get keys from remote server ({e})");
                return vec![];
            }
        };

        let mut identities = Vec::new();
        let mut items = Vec::new();

        for ssh_key in ssh_keys {
            let public_key_text = match read_key_field(&crypt, &ssh_key, BwField::PublicKey) {
                Ok(public_key) => public_key,
                Err(e) => {
                    warn!("Failed to decrypt an SSH key item's public key: {e}");
                    continue;
                }
            };

            // The item's name is what the clients show, so it's the comment.
            let name = read_key_field(&crypt, &ssh_key, BwField::Name);
            let label = name.as_ref().unwrap_or(&public_key_text).as_str();

            let public_key = match PublicKey::from_openssh(public_key_text.trim()) {
                Ok(pk) => pk,
                Err(e) => {
                    self.warn_once(
                        &public_key_text,
                        &format!("Not offering '{label}': failed to parse its public key ({e})"),
                    );
                    continue;
                }
            };

            items.push((
                public_key.key_data().clone(),
                name.as_ref().ok().map(|name| name.to_string()),
            ));

            if let Err(e) = check_signable(public_key.key_data()) {
                self.warn_once(&public_key_text, &format!("Not offering '{label}': {e}"));
                continue;
            }

            // A name we can't read is no reason to hide the key.
            let comment = match name {
                Ok(name) => name.to_string(),
                Err(e) => {
                    let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
                    warn!("Showing {fingerprint} by its fingerprint, its name failed to decrypt: {e}");
                    fingerprint
                }
            };

            identities.push(Identity {
                credential: KeyData::from(public_key).into(),
                comment,
            });
        }

        self.forget_changed_keys(&items);
        self.warn_unknown_keys(&items);

        info!("Returning {} SSH identities", identities.len());
        identities
    }

    /// Tell about the settings that name keys which aren't there.
    fn warn_unknown_keys(&self, items: &[(KeyData, Option<String>)]) {
        let known = items
            .iter()
            .flat_map(|(key, name)| [Some(key.fingerprint(HashAlg::Sha256).to_string()), name.clone()])
            .flatten()
            .collect();

        for warning in self.shared.config.unknown_keys(&known) {
            self.warn_once(&warning, &warning);
        }
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Signature> {
        // Convert the request credential to a PublicKey for comparison. For a
        // certificate this is the certified key, which is what we hold.
        let request_pubkey: PublicKey = request.credential.key_data().clone().into();

        // this'll lookup the cache first and fallback on asking the server
        let key = self.find_key(&request_pubkey).context("No matching private key found")?;

        self.confirm(&key)?;

        let private_key = key.private_key;

        // Sign the data using the private key
        // For SSH agent protocol, we need to create a raw cryptographic signature
        // not an SSH signature format (which includes namespace)
        if let KeypairData::Ed25519(ed25519_keypair) = private_key.key_data() {
            // ssh-key only converts to ed25519-dalek 2, so build the
            // SigningKey from the seed and check it matches the public half.
            let seed = Zeroizing::new(ed25519_keypair.private.to_bytes());
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);

            if signing_key.verifying_key().as_bytes() != ed25519_keypair.public.as_ref() {
                bail!("Failed to convert Ed25519 key: public key mismatch");
            }

            // Sign the data directly
            let sig: ed25519_dalek::Signature = signing_key.sign(&request.data);

            // Create the SSH agent signature
            let algorithm = Algorithm::new("ssh-ed25519").context("Invalid algorithm")?;

            let signature = Signature::new(algorithm, sig.to_bytes().to_vec()).context("Failed to create signature")?;

            info!("Successfully signed data with Ed25519 key");
            return Ok(signature);
        }

        if let KeypairData::Rsa(rsa_keypair) = private_key.key_data() {
            let signature = sign_rsa(rsa_keypair, &request.data, request.flags)?;

            info!("Successfully signed data with RSA key ({})", signature.algorithm());
            return Ok(signature);
        }

        if let KeypairData::Ecdsa(ecdsa_keypair) = private_key.key_data() {
            let signature = sign_ecdsa(ecdsa_keypair, &request.data)?;

            info!("Successfully signed data with ECDSA key ({})", signature.algorithm());
            return Ok(signature);
        }

        bail!("Only Ed25519, ECDSA and RSA keys are currently supported")
    }

    fn extension(&mut self, extension: &Extension) -> Result<Option<Extension>> {
        match extension.name.as_str() {
            // Handle the query extension - returns which extensions are supported
            "query" => {
                // Return a list of supported extensions
                let supported_extensions = b"query\0session-bind@openssh.com".to_vec();
                Ok(Some(Extension {
                    name: "query".to_string(),
                    details: supported_extensions.into(),
                }))
            }

            // Tells the requests a server makes, with agent forwarding, from
            // those of a local `ssh`
            "session-bind@openssh.com" => {
                self.bind(extension.details.as_ref())
                    .context("session-bind: malformed details")?;

                // Return success with no response data
                Ok(None)
            }

            // Unknown or unsupported extension
            name => bail!("unsupported extension: {name}"),
        }
    }

    /// Turn a request into the response we owe the client.
    ///
    /// A failed request is a `Failure` response, not a dead connection, so this
    /// deliberately swallows errors after logging them.
    fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::RequestIdentities => Response::IdentitiesAnswer(self.request_identities()),
            Request::SignRequest(request) => match self.sign(&request) {
                Ok(signature) => Response::SignResponse(signature),
                Err(e) => {
                    error!("unable to sign ({e:#})");
                    Response::Failure
                }
            },
            Request::Extension(extension) => match self.extension(&extension) {
                Ok(Some(response)) => Response::ExtensionResponse(response),
                Ok(None) => Response::Success,
                Err(e) => {
                    warn!("{e:#}");
                    Response::ExtensionFailure
                }
            },
            other => {
                warn!("unsupported request: {}", other.message_id());
                Response::Failure
            }
        }
    }
}

/// Read one length prefixed request, or `None` once the client hangs up.
fn read_request<R>(stream: &mut R) -> Result<Option<Request>>
where
    R: Read,
{
    let mut len_buf = [0u8; 4];

    match stream.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("Failed to read the agent message length"),
    }

    let len = usize::try_from(u32::from_be_bytes(len_buf))?;

    if len > MAX_MESSAGE_LEN {
        bail!("agent message of {len} bytes is over the {MAX_MESSAGE_LEN} byte limit");
    }

    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .with_context(|| format!("Failed to read a {len} byte agent message"))?;

    let mut reader = buf.as_slice();
    let request = Request::decode(&mut reader).context("Failed to decode the agent message")?;

    Ok(Some(request))
}

/// Write a response, length prefixed the way the client expects it.
fn write_response<W>(stream: &mut W, response: &Response) -> Result<()>
where
    W: Write,
{
    let len = u32::try_from(response.encoded_len().context("Failed to size the agent response")?)?;

    let mut out = Vec::new();
    len.encode(&mut out).context("Failed to encode the response length")?;
    response.encode(&mut out).context("Failed to encode the response")?;

    stream.write_all(&out).context("Failed to write the agent response")?;
    stream.flush().context("Failed to flush the agent response")?;

    Ok(())
}

/// Serve one client until it hangs up.
fn session_loop(mut agent: BwSshAgent, mut stream: UnixStream) -> Result<()> {
    loop {
        let Some(request) = read_request(&mut stream)? else {
            info!("ssh client disconnected");
            return Ok(());
        };

        info!("Request: {}", request.message_id());

        let response = agent.handle(request);

        write_response(&mut stream, &response)?;
    }
}

////////////////////////////////////////////////////////////////////////////////
// SERVER
////////////////////////////////////////////////////////////////////////////////

pub struct SshAgentServer {
    listener: UnixListener,
    socket_path: PathBuf,
    shared: Shared,
}

impl SshAgentServer {
    pub fn new(secrets: Secrets, config: AgentConfig) -> Result<Self> {
        let data_dir = dirs::data_dir().context("Failed to determine data directory for SSH agent socket")?;
        let data_dir = data_dir.join(UBW_DATA_DIR);

        // create data dir if it doesn't exist
        if !data_dir.exists() {
            fs::create_dir_all(&data_dir)
                .with_context(|| format!("Failed to create data directory at {}", data_dir.display()))?;
        }

        let socket_name = format!("{SOCK_PREFIX}.sock");
        let socket_path = data_dir.join(socket_name);

        if socket_path.exists() {
            warn!("deleting {}", socket_path.display());
            fs::remove_file(&socket_path).with_context(|| {
                format!(
                    "Failed to remove existing SSH agent socket at {}",
                    socket_path.display()
                )
            })?;
        }

        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("Failed to bind SSH agent socket at {}", socket_path.display()))?;

        let perms = Permissions::from_mode(0o600);
        fs::set_permissions(&socket_path, perms).with_context(|| {
            format!(
                "Failed to set permissions on SSH agent socket at {}",
                socket_path.display()
            )
        })?;

        Ok(Self {
            listener,
            socket_path,
            shared: Shared {
                secrets,
                config: Arc::new(config),
                warned: Arc::default(),
                refused: Arc::default(),
                ask: confirm::ask,
            },
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Serve ssh clients until the listener breaks.
    ///
    /// One thread per connection: `ssh` keeps its connection open for the whole
    /// session, so a serial loop would block the second `ssh` indefinitely.
    pub fn accept_loop(&self, shutdown: &Sender<ShutdownReason>) {
        loop {
            info!("accepting ssh clients");

            let client = match self.listener.accept() {
                Ok((client, _)) => client,
                Err(e) => {
                    error!("ssh accept failure ({e})");
                    signal_shutdown(shutdown, ShutdownReason::ListenerFailed("ssh-agent"));
                    return;
                }
            };

            let agent = BwSshAgent::new(self.shared.clone(), peer::pid(&client));

            let spawned = thread::Builder::new().name("ssh-client".into()).spawn(move || {
                if let Err(e) = session_loop(agent, client) {
                    error!("ssh session failed ({e})");
                }
            });

            if let Err(e) = spawned {
                error!("unable to spawn an ssh client thread ({e})");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rsa::rand_core::OsRng;
    use rsa::signature::Verifier;
    use ssh_agent_lib::ssh_key::{
        AlgorithmName, EcdsaCurve, LineEnding, private::OpaqueKeypair, public::OpaquePublicKey,
    };

    use super::*;
    use crate::commands::agent::secrets::tests::{secrets, session};
    use ssh_agent_lib::proto::extension::SessionBind;

    const DATA: &[u8] = b"session identifier and userauth request";

    /// An agent with `key` already cached, so signing never asks the vault.
    fn agent_with(key: &PrivateKey) -> Result<BwSshAgent> {
        agent_with_settings(key, &["test"], "{}", |_, _| bail!("asked the user"))
    }

    fn agent_with_settings(
        key: &PrivateKey,
        names: &[&str],
        config: &str,
        ask: fn(&str, Option<i32>) -> Result<bool>,
    ) -> Result<BwSshAgent> {
        let public = PublicKey::from(key.public_key().key_data().clone()).to_openssh()?;
        let secrets = secrets()?;
        secrets.log_in(&session(0)?)?;
        secrets.add_ssh_key(
            secrets.login()?,
            &public,
            &SshKey {
                names: names.iter().map(|name| Some((*name).to_string())).collect(),
                private_key: key.clone(),
            },
        )?;

        let shared = Shared {
            secrets,
            config: Arc::new(serde_json::from_str(config)?),
            warned: Arc::default(),
            refused: Arc::default(),
            ask,
        };

        Ok(BwSshAgent::new(shared, Some(1234)))
    }

    fn request(key: &PrivateKey) -> Request {
        Request::SignRequest(SignRequest {
            credential: key.public_key().key_data().clone().into(),
            data: DATA.to_vec(),
            flags: RSA_SHA2_512,
        })
    }

    /// What `ssh` sends when it connects to the agent.
    fn session_bind(host: &PrivateKey, is_forwarding: bool) -> Result<Request> {
        let session_id = vec![7; 32];

        Ok(Request::Extension(Extension::new_message(SessionBind {
            host_key: host.public_key().key_data().clone(),
            signature: rsa::signature::Signer::try_sign(host, &session_id)?,
            session_id,
            is_forwarding,
        })?))
    }

    fn rsa_key(bits: usize) -> Result<PrivateKey> {
        let key = rsa::RsaPrivateKey::new(&mut OsRng, bits)?;
        Ok(PrivateKey::new(KeypairData::Rsa(RsaKeypair::try_from(&key)?), "test")?)
    }

    fn sign(key: &PrivateKey, flags: u32) -> Result<Signature> {
        agent_with(key)?.sign(&SignRequest {
            credential: key.public_key().key_data().clone().into(),
            data: DATA.to_vec(),
            flags,
        })
    }

    /// Why the agent refused to sign, failing if it signed anyway.
    fn refusal(key: &PrivateKey, flags: u32) -> Result<String> {
        match sign(key, flags) {
            Ok(_) => bail!("signed when it should have refused"),
            Err(e) => Ok(format!("{e:#}")),
        }
    }

    fn verify(key: &PrivateKey, signature: &Signature) -> bool {
        Verifier::verify(key.public_key().key_data(), DATA, signature).is_ok()
    }

    #[test]
    fn rsa_signs_with_the_requested_hash() -> Result<()> {
        let key = rsa_key(2048)?;
        check_signable(key.public_key().key_data())?;

        for (flags, algorithm) in [
            (RSA_SHA2_512, "rsa-sha2-512"),
            (RSA_SHA2_256, "rsa-sha2-256"),
            (RSA_SHA2_256 | RSA_SHA2_512, "rsa-sha2-512"),
        ] {
            let signature = sign(&key, flags)?;

            assert_eq!(signature.algorithm().as_str(), algorithm);
            assert!(verify(&key, &signature), "{algorithm} signature does not verify");
        }

        Ok(())
    }

    #[test]
    fn created_keys_sign_after_the_vault_round_trip() -> Result<()> {
        use crate::commands::ssh::{KeySpec, VaultKey, generate_key};

        let specs = [
            KeySpec::Rsa { bits: 2048 },
            KeySpec::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            KeySpec::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            KeySpec::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            KeySpec::Ed25519,
        ];

        for spec in specs {
            // What `ubw ssh-keys create` stores, parsed back the way
            // `find_key_remote` reads it.
            let stored = VaultKey::new(&generate_key(&spec)?)?;
            let key = PrivateKey::from_openssh(stored.private_key.as_bytes())?;

            let signature = sign(&key, RSA_SHA2_512)?;
            assert!(
                verify(&key, &signature),
                "{} signature does not verify",
                signature.algorithm()
            );
        }

        Ok(())
    }

    #[test]
    fn rsa_without_a_sha2_flag_is_refused() -> Result<()> {
        assert!(refusal(&rsa_key(2048)?, 0)?.contains("SHA-1"));
        Ok(())
    }

    #[test]
    fn rsa_under_2048_bits_is_refused() -> Result<()> {
        let key = rsa_key(1024)?;

        assert!(check_signable(key.public_key().key_data()).is_err());
        assert!(refusal(&key, RSA_SHA2_512)?.contains("too small"));

        Ok(())
    }

    #[test]
    fn ed25519_still_signs() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        check_signable(key.public_key().key_data())?;

        let signature = sign(&key, 0)?;

        assert_eq!(signature.algorithm().as_str(), "ssh-ed25519");
        assert!(verify(&key, &signature));

        Ok(())
    }

    #[test]
    fn ecdsa_signs_on_every_curve() -> Result<()> {
        for (curve, algorithm) in [
            (EcdsaCurve::NistP256, "ecdsa-sha2-nistp256"),
            (EcdsaCurve::NistP384, "ecdsa-sha2-nistp384"),
            (EcdsaCurve::NistP521, "ecdsa-sha2-nistp521"),
        ] {
            let key = PrivateKey::random(&mut OsRng, Algorithm::Ecdsa { curve })?;
            check_signable(key.public_key().key_data())?;

            // The RSA flags mean nothing to ECDSA, as with OpenSSH's agent.
            for flags in [0, RSA_SHA2_256, RSA_SHA2_512] {
                let signature = sign(&key, flags)?;

                assert_eq!(signature.algorithm().as_str(), algorithm);
                assert!(verify(&key, &signature), "{algorithm} signature does not verify");
            }
        }

        Ok(())
    }

    #[test]
    fn ecdsa_private_key_that_isnt_the_public_one_is_refused() -> Result<()> {
        let curve = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        };
        let ours = PrivateKey::random(&mut OsRng, curve.clone())?;
        let theirs = PrivateKey::random(&mut OsRng, curve)?;

        let (
            KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }),
            KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, .. }),
        ) = (ours.key_data(), theirs.key_data())
        else {
            bail!("not P-384 keys");
        };

        let mixed = EcdsaKeypair::NistP384 {
            public: *public,
            private: private.clone(),
        };

        let error = match sign_ecdsa(&mixed, DATA) {
            Ok(_) => bail!("signed with a private key that isn't the public one"),
            Err(e) => format!("{e:#}"),
        };
        assert!(error.contains("doesn't verify against the public key"), "{error}");

        Ok(())
    }

    #[test]
    fn other_key_types_are_not_offered() -> Result<()> {
        let algorithm = Algorithm::Other(AlgorithmName::new("unknown@example.com")?);
        let public = OpaquePublicKey::new(vec![1; 32], algorithm);
        let key = PrivateKey::new(KeypairData::Other(OpaqueKeypair::new(vec![2; 32], public)), "")?;

        assert!(check_signable(key.public_key().key_data()).is_err());
        assert!(refusal(&key, 0)?.contains("Only Ed25519, ECDSA and RSA"));

        Ok(())
    }

    #[test]
    fn stored_public_keys_match_whatever_their_comment() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let wanted = key.public_key().key_data();

        let bare = PublicKey::from(wanted.clone()).to_openssh()?;
        let mut commented = key.public_key().clone();
        commented.set_comment("user@host");

        assert!(holds_key(&bare, wanted));
        assert!(holds_key(&commented.to_openssh()?, wanted));
        assert!(holds_key(&format!("  {bare}\n"), wanted));
        assert!(!holds_key(&other.public_key().to_openssh()?, wanted));
        assert!(!holds_key("not a key", wanted));

        Ok(())
    }

    #[test]
    fn cached_keys_that_changed_in_the_vault_are_forgotten() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let agent = agent_with_settings(&key, &["one", "two"], "{}", |_, _| Ok(false))?;
        let public = PublicKey::from(key.public_key().key_data().clone()).to_openssh()?;
        let cached = || agent.shared.secrets.ssh_key(&public).is_ok_and(|key| key.is_some());

        let item = |name: &str| (key.public_key().key_data().clone(), Some(name.to_string()));
        agent.forget_changed_keys(&[item("one"), item("two")]);
        assert!(cached());

        // Renamed, which the settings may be about.
        agent.forget_changed_keys(&[item("one"), item("three")]);
        assert!(!cached());

        // Trashed or archived: the vault no longer offers it.
        let agent = agent_with(&key)?;
        agent.forget_changed_keys(&[]);
        assert!(agent.shared.secrets.ssh_key(&public)?.is_none());

        Ok(())
    }

    #[test]
    fn only_forwarded_requests_are_asked_about() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;

        // `agent_with` fails to ask, so a signature means it didn't
        let mut agent = agent_with(&key)?;
        assert!(matches!(agent.handle(request(&key)), Response::SignResponse(_)));

        // `ssh` logging in to a server
        assert!(matches!(agent.handle(session_bind(&host, false)?), Response::Success));
        assert!(matches!(agent.handle(request(&key)), Response::SignResponse(_)));

        // `ssh` passing on what the server asks for
        assert!(matches!(agent.handle(session_bind(&host, true)?), Response::Success));
        assert!(matches!(agent.handle(request(&key)), Response::Failure));

        // The server can't take that back
        assert!(matches!(agent.handle(session_bind(&host, false)?), Response::Success));
        assert!(matches!(agent.handle(request(&key)), Response::Failure));

        Ok(())
    }

    #[test]
    fn a_session_bind_we_cant_read_counts_as_forwarded() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let mut agent = agent_with(&key)?;

        let malformed = Request::Extension(Extension {
            name: "session-bind@openssh.com".into(),
            details: vec![1, 2, 3].into(),
        });
        assert!(matches!(agent.handle(malformed), Response::ExtensionFailure));
        assert!(matches!(agent.handle(request(&key)), Response::Failure));

        Ok(())
    }

    #[test]
    fn the_user_is_told_what_it_is_about() -> Result<()> {
        static ASKED: Mutex<Vec<String>> = Mutex::new(Vec::new());

        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;

        let mut agent = agent_with_settings(&key, &["github", "gitlab"], "{}", |question, pid| {
            assert_eq!(pid, Some(1234));
            ASKED.lock().map_err(|_| anyhow!("poisoned"))?.push(question.to_string());
            Ok(true)
        })?;

        agent.handle(session_bind(&host, true)?);
        assert!(matches!(agent.handle(request(&key)), Response::SignResponse(_)));

        let asked = ASKED.lock().map_err(|_| anyhow!("poisoned"))?.join("\n");
        assert!(asked.contains("'github', 'gitlab'"), "{asked}");
        assert!(asked.contains(&key.fingerprint(HashAlg::Sha256).to_string()), "{asked}");
        assert!(
            asked.contains(&host.fingerprint(HashAlg::Sha256).to_string()),
            "{asked}"
        );

        Ok(())
    }

    #[test]
    fn a_no_is_for_the_whole_connection() -> Result<()> {
        static ASKED: Mutex<u32> = Mutex::new(0);

        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;

        let mut agent = agent_with_settings(&key, &["test"], r#"{"confirm_ssh": "always"}"#, |_, _| {
            let mut asked = ASKED.lock().map_err(|_| anyhow!("poisoned"))?;
            *asked = asked.saturating_add(1);
            Ok(false)
        })?;

        for _ in 0..3 {
            assert!(matches!(agent.handle(request(&key)), Response::Failure));
        }
        assert_eq!(ASKED.lock().map_or(0, |asked| *asked), 1);

        Ok(())
    }

    #[test]
    fn a_server_cant_ask_again_by_reconnecting() -> Result<()> {
        static ASKED: Mutex<u32> = Mutex::new(0);

        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let server = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;

        let agent = agent_with_settings(&key, &["test"], "{}", |_, _| {
            // Long enough for the other connections to be waiting
            thread::sleep(Duration::from_millis(200));
            let mut asked = ASKED.lock().map_err(|_| anyhow!("poisoned"))?;
            *asked = asked.saturating_add(1);
            Ok(false)
        })?;

        let sign_for = |server: &PrivateKey| -> Result<bool> {
            let mut connection = BwSshAgent::new(agent.shared.clone(), None);
            connection.handle(session_bind(server, true)?);
            Ok(matches!(connection.handle(request(&key)), Response::SignResponse(_)))
        };

        // Several at once, then another
        thread::scope(|scope| {
            let connections: Vec<_> = (0..4).map(|_| scope.spawn(|| sign_for(&server))).collect();

            for connection in connections {
                assert!(matches!(connection.join(), Ok(Ok(false))));
            }
        });
        assert!(!sign_for(&server)?);
        assert_eq!(ASKED.lock().map_or(0, |asked| *asked), 1);

        // Which says nothing about another server, nor about the user's own ssh
        assert!(!sign_for(&other)?);
        assert_eq!(ASKED.lock().map_or(0, |asked| *asked), 2);

        let mut local = BwSshAgent::new(agent.shared.clone(), None);
        assert!(matches!(local.handle(request(&key)), Response::SignResponse(_)));

        Ok(())
    }

    #[test]
    fn listed_keys_are_always_asked_about() -> Result<()> {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();

        for (listed, asks) in [("work", true), (fingerprint.as_str(), true), ("home", false)] {
            let config = serde_json::json!({ "confirm_ssh": "never", "confirm_ssh_keys": [listed] });
            let mut agent = agent_with_settings(&key, &["work-old", "work"], &config.to_string(), |_, _| Ok(false))?;

            assert_eq!(
                matches!(agent.handle(request(&key)), Response::Failure),
                asks,
                "{listed}"
            );
        }

        Ok(())
    }

    /// An ECDSA private value as OpenSSH writes it: a minimal mpint, so
    /// without leading zeros, bar one the top bit calls for.
    fn openssh_minimal(value: &[u8], _size: usize) -> Vec<u8> {
        let digits = value
            .iter()
            .position(|&byte| byte != 0)
            .and_then(|first| value.get(first..))
            .unwrap_or_default();

        match digits.first() {
            Some(top) if top & 0x80 != 0 => [&[0], digits].concat(),
            _ => digits.to_vec(),
        }
    }

    /// A binary private key as OpenSSH writes the file.
    fn openssh_pem(key: &[u8]) -> Result<String> {
        const LABEL: &str = "OPENSSH PRIVATE KEY";

        let len = pem::encapsulated_len_wrapped(LABEL, OPENSSH_PEM_WIDTH, LineEnding::LF, key.len())
            .map_err(|e| anyhow!("{e}"))?;
        let mut out = vec![0; len];

        let mut encoder = pem::Encoder::new_wrapped(LABEL, OPENSSH_PEM_WIDTH, LineEnding::LF, &mut out)
            .map_err(|e| anyhow!("{e}"))?;
        encoder.encode(key).map_err(|e| anyhow!("{e}"))?;
        let written = encoder.finish().map_err(|e| anyhow!("{e}"))?;

        out.truncate(written);
        Ok(String::from_utf8(out)?)
    }

    #[test]
    fn short_ecdsa_private_values_as_openssh_writes_them_are_read() -> Result<()> {
        let algorithm = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        };

        // About 1 in 4 P-521 values are short as a minimal mpint.
        for _ in 0..200 {
            let key = PrivateKey::random(&mut OsRng, algorithm.clone())?;
            let text = key.to_openssh(LineEnding::LF)?;

            let Some(short) = rewrite_ecdsa_private_value(&text, openssh_minimal)? else {
                continue;
            };
            let short = openssh_pem(&short)?;

            assert!(
                PrivateKey::from_openssh(&short).is_err(),
                "ssh-key reads short ECDSA values now, so parse_private_key can go"
            );

            let parsed = parse_private_key(&short)?;
            assert!(parsed == key, "the padded key is not the original one");

            return Ok(());
        }

        bail!("no P-521 key with a short private value in 200 tries")
    }

    #[test]
    fn keys_that_need_no_padding_parse_as_before() -> Result<()> {
        for algorithm in [
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            Algorithm::Ed25519,
        ] {
            let key = PrivateKey::random(&mut OsRng, algorithm)?;
            assert_eq!(parse_private_key(&key.to_openssh(LineEnding::LF)?)?, key);
        }

        assert!(parse_private_key("not a key").is_err());

        Ok(())
    }
}
