use std::{num::NonZero, str::FromStr};

use bitwarden_encoding::B64;
use log::{error, info};

use bitwarden_crypto::{
    Decryptable, EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable, KeyStore, KeyStoreContext, MasterKey,
    SymmetricCryptoKey, key_slot_ids,
};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::{
    api_types::BwAuth,
    error::{Error, Result},
    item::{BwField, ItemContentV1},
};

// bitwarden-crypto only handles item keys through a key store, whose slots
// these are. Ours live for one operation, so every key is a local one.
key_slot_ids! {
    #[symmetric]
    enum SymmetricSlot {
        #[local]
        Local(LocalId),
    }

    #[private]
    enum PrivateSlot {
        #[local]
        Local(LocalId),
    }

    #[signing]
    enum SigningSlot {
        #[local]
        Local(LocalId),
    }

    Slots => SymmetricSlot, PrivateSlot, SigningSlot;
}

// The most the Bitwarden clients let an account choose. The server tells us how
// much work to do, so don't take its word for it: it could keep us busy forever.
const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
const ARGON2_MAX_ITERATIONS: u32 = 10;
/// In MiB.
const ARGON2_MAX_MEMORY: u32 = 1024;
const ARGON2_MAX_PARALLELISM: u32 = 16;

pub struct BwCrypt {
    symmetric_key: SymmetricCryptoKey,
}

fn hash_password<E, P>(email: E, password: P, kdf: &Kdf) -> Result<B64>
where
    E: AsRef<str>,
    P: AsRef<str>,
{
    let master_key = MasterKey::derive(password.as_ref(), email.as_ref(), kdf)?;
    let password_hash =
        master_key.derive_master_key_hash(password.as_ref().as_bytes(), HashPurpose::ServerAuthorization);

    Ok(password_hash)
}

/// The KDF an account derives its master key with, from the settings the server
/// has for it.
pub fn build_kdf(kdf_type: u8, iterations: u32, memory: Option<u32>, parallelism: Option<u32>) -> Result<Kdf> {
    let up_to =
        |max: u32, value: Option<u32>| value.filter(|v| *v <= max).and_then(NonZero::new).ok_or(Error::InvalidKDF);

    match kdf_type {
        0 => Ok(Kdf::PBKDF2 {
            iterations: up_to(PBKDF2_MAX_ITERATIONS, Some(iterations))?,
        }),
        1 => Ok(Kdf::Argon2id {
            iterations: up_to(ARGON2_MAX_ITERATIONS, Some(iterations))?,
            memory: up_to(ARGON2_MAX_MEMORY, memory)?,
            parallelism: up_to(ARGON2_MAX_PARALLELISM, parallelism)?,
        }),
        other => Err(Error::UnsupportedKDF(other)),
    }
}

pub fn build_password_hash<E, P>(kdf: &Kdf, email: E, password: P) -> Result<String>
where
    E: AsRef<str>,
    P: AsRef<str>,
{
    let b64_data = hash_password(email, password, kdf)?;

    Ok(String::from(b64_data))
}

/// An `otpauth://` URL with its secret in upper case, the only one base32 has.
fn uppercase_secret(url: &str) -> String {
    let Some((before, after)) = url.split_once("secret=") else {
        return url.to_string();
    };

    let (secret, rest) = after.split_at(after.find('&').unwrap_or(after.len()));

    format!("{before}secret={}{rest}", secret.to_uppercase())
}

impl BwCrypt {
    pub fn from_password<E, P>(email: E, password: P, auth: &BwAuth) -> Result<Self>
    where
        E: AsRef<str>,
        P: AsRef<str>,
    {
        let kdf = auth.kdf()?;

        // this takes a long time in debug
        info!("deriving master key");
        let master = MasterKey::derive(password.as_ref(), email.as_ref(), &kdf)?;

        let enc_key = EncString::from_str(&auth.key)?;

        let symmetric_key: SymmetricCryptoKey = master.decrypt_user_key(enc_key)?;

        Ok(Self { symmetric_key })
    }

    pub fn from_encoded_key<S>(encoded_key: S) -> Result<Self>
    where
        S: AsRef<str>,
    {
        let symmetric_key = SymmetricCryptoKey::try_from(encoded_key.as_ref().to_string())?;

        Ok(Self { symmetric_key })
    }

    /// Whether the account has V2 encryption, going by its user key.
    ///
    /// The server also says so, in a security state the account signs so the
    /// server can't turn V2 off. We don't need it: this key comes out of what
    /// the master password encrypts, which the server can't forge either. It
    /// could replay an old one, but then it could replay an old state too.
    #[must_use]
    pub fn is_v2(&self) -> bool {
        !matches!(
            self.symmetric_key,
            SymmetricCryptoKey::Aes256CbcKey(_) | SymmetricCryptoKey::Aes256CbcHmacKey(_)
        )
    }

    /// The id of the user key, None for one of a kind that has no id.
    #[must_use]
    pub fn key_id(&self) -> Option<String> {
        self.symmetric_key.key_id().map(|id| id.to_string())
    }

    /// Run `f` with the key an item is encrypted with: its own, which the user
    /// key encrypts, or the user key itself for an item that has none.
    fn with_item_key<T>(
        &self,
        item_key: Option<&str>,
        f: impl FnOnce(&mut KeyStoreContext<Slots>, SymmetricSlot) -> Result<T>,
    ) -> Result<T> {
        let store = KeyStore::<Slots>::default();
        let mut ctx = store.context();

        let mut key = ctx.add_local_symmetric_key(self.symmetric_key.clone());

        if let Some(item_key) = item_key {
            key = ctx.unwrap_symmetric_key(key, &EncString::parse_strict(item_key)?)?;
        }

        f(&mut ctx, key)
    }

    /// Decrypt one field of an item whose fields are encrypted one by one.
    pub fn decrypt_field(&self, item_key: Option<&str>, value: &str) -> Result<Zeroizing<String>> {
        let value = EncString::parse_strict(value)?;

        self.with_item_key(item_key, |ctx, key| {
            let plain: String = value.decrypt(ctx, key)?;
            Ok(Zeroizing::new(plain))
        })
    }

    /// Read one field of a sealed item, None if the item doesn't have it.
    pub fn unseal_field(
        &self,
        item_key: Option<&str>,
        data: &str,
        field: BwField,
    ) -> Result<Option<Zeroizing<String>>> {
        self.with_item_key(item_key, |ctx, key| {
            Ok(ItemContentV1::unseal(data, key, ctx)?.field(field))
        })
    }

    /// Seal a new item under a key of its own. Returns that key, encrypted with
    /// the user key, and the sealed item.
    pub fn seal(&self, content: ItemContentV1) -> Result<(String, String)> {
        self.with_item_key(None, |ctx, user_key| {
            let item_key = ctx.generate_symmetric_key();
            let data = content.seal(item_key, ctx)?;

            Ok((ctx.wrap_symmetric_key(user_key, item_key)?.to_string(), data))
        })
    }

    pub fn decrypt<S>(&self, encoded: S) -> Result<Vec<u8>>
    where
        S: AsRef<str>,
    {
        let enc_string = EncString::from_str(encoded.as_ref())?;

        let decrypted = enc_string.decrypt_with_key(&self.symmetric_key)?;

        Ok(decrypted)
    }

    /// Encrypt text with the user key, the way the Bitwarden clients store a
    /// field of a personal vault item.
    pub fn encrypt<S>(&self, plain: S) -> Result<String>
    where
        S: AsRef<str>,
    {
        let encrypted = plain.as_ref().encrypt_with_key(&self.symmetric_key)?;

        Ok(encrypted.to_string())
    }

    /// The current code of a login's TOTP secret, which is an `otpauth://` URL or
    /// the bare secret in base32.
    pub fn totp_code(totp_string: &str) -> Result<String> {
        if totp_string.starts_with("otpauth://") {
            // Try parsing with validation first
            let totp = match Totp::from_url(totp_string) {
                Ok(v) => v,
                Err(e) => {
                    // If from_url fails, try the unchecked variant
                    info!("from_url failed ({e}), attempting from_url_unchecked");

                    match Totp::from_url_unchecked(totp_string) {
                        Ok(v) => v,
                        Err(e) => {
                            // If unchecked also fails (e.g., invalid base32 with lowercase),
                            // try normalizing the URL by uppercasing the secret parameter
                            info!("from_url_unchecked failed ({e}), attempting to normalize secret to uppercase");

                            match Totp::from_url_unchecked(uppercase_secret(totp_string)) {
                                Ok(v) => v,
                                Err(e) => {
                                    // not the url itself: it has the secret
                                    error!("unable to parse the otpauth url ({e})");
                                    return Err(e.into());
                                }
                            }
                        }
                    }
                }
            };
            Ok(totp.generate_current().to_string())
        } else {
            let secret = Secret::try_from_base32(totp_string)?;

            let builder = Builder::new()
                .with_algorithm(Algorithm::SHA1)
                .with_digits(6)
                .with_skew(1)
                .with_step_duration(30)
                .with_secret(secret)
                .with_issuer(Some("example"))
                .with_account_name("test@example.com");

            // Try with validation first
            let totp = match builder.clone().build() {
                Ok(v) => v,
                Err(e) => {
                    // If validation fails (likely due to short secret < 128 bits),
                    // skip the RFC compliance checks
                    info!("Builder::build failed ({e}), attempting build_noncompliant for short secret");
                    builder.build_noncompliant()
                }
            };
            Ok(totp.generate_current().to_string())
        }
    }

    #[must_use]
    pub fn export(&self) -> String {
        String::from(self.symmetric_key.to_base64())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::{
        ARGON2_MAX_ITERATIONS, ARGON2_MAX_MEMORY, ARGON2_MAX_PARALLELISM, BwCrypt, PBKDF2_MAX_ITERATIONS, build_kdf,
        build_password_hash, uppercase_secret,
    };
    use crate::error::{Error, Result};

    #[test]
    fn argon2id_password_hash_matches_bitwardens() -> Result<()> {
        // from bitwarden-crypto's own tests
        let hash = build_password_hash(&build_kdf(1, 4, Some(32), Some(2))?, "test_salt", "asdfasdf")?;

        assert_eq!(hash, "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");

        Ok(())
    }

    #[test]
    fn only_the_secret_of_an_otpauth_url_is_uppercased() {
        for (url, expected) in [
            ("otpauth://totp/a?secret=jbswy3dp", "otpauth://totp/a?secret=JBSWY3DP"),
            (
                "otpauth://totp/a?secret=jbswy3dp&issuer=é",
                "otpauth://totp/a?secret=JBSWY3DP&issuer=é",
            ),
            (
                "otpauth://totp/é?issuer=b&secret=é&period=30",
                "otpauth://totp/é?issuer=b&secret=É&period=30",
            ),
            ("otpauth://totp/a?secret=", "otpauth://totp/a?secret="),
            ("otpauth://totp/a?issuer=b", "otpauth://totp/a?issuer=b"),
        ] {
            assert_eq!(uppercase_secret(url), expected);
        }
    }

    #[test]
    fn a_lowercase_totp_secret_works() {
        assert!(BwCrypt::totp_code("otpauth://totp/a?secret=jbswy3dpehpk3pxp&issuer=b").is_ok());
    }

    #[test]
    fn kdf_settings_that_make_no_sense_are_refused() {
        assert!(build_kdf(0, 600_000, None, None).is_ok());
        assert!(build_kdf(0, PBKDF2_MAX_ITERATIONS, None, None).is_ok());
        assert!(
            build_kdf(
                1,
                ARGON2_MAX_ITERATIONS,
                Some(ARGON2_MAX_MEMORY),
                Some(ARGON2_MAX_PARALLELISM)
            )
            .is_ok()
        );

        for (kdf_type, iterations, memory, parallelism) in [
            (0, 0, None, None),
            (0, PBKDF2_MAX_ITERATIONS + 1, None, None),
            (1, ARGON2_MAX_ITERATIONS + 1, Some(32), Some(4)),
            (1, 6, Some(32), Some(ARGON2_MAX_PARALLELISM + 1)),
            (1, 6, None, Some(4)),
            (1, 6, Some(32), None),
            (1, 6, Some(0), Some(4)),
            (1, 6, Some(ARGON2_MAX_MEMORY + 1), Some(4)),
        ] {
            assert!(matches!(
                build_kdf(kdf_type, iterations, memory, parallelism),
                Err(Error::InvalidKDF)
            ));
        }

        assert!(matches!(build_kdf(2, 6, None, None), Err(Error::UnsupportedKDF(2))));
    }

    #[test]
    fn encrypt_round_trips_through_decrypt() -> Result<()> {
        let crypt = BwCrypt {
            symmetric_key: SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        };

        let encrypted = crypt.encrypt("ssh-ed25519 AAAA")?;

        // type 2, AES-256-CBC with an HMAC-SHA256, like every v1 vault field
        assert!(encrypted.starts_with("2."), "{encrypted}");
        assert_eq!(crypt.decrypt(&encrypted)?, b"ssh-ed25519 AAAA");

        Ok(())
    }
}
