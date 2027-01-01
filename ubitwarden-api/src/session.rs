use std::{
    ops::Deref,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log::{error, info};
use serde::{Deserialize, Serialize};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    api::BwApi,
    api_types::{BwAuth, BwCipher, BwCipherData, BwFolder},
    crypto::BwCrypt,
    error::{Error, Result},
    item::{BwField, ItemContentV1},
};

const BW_SESSION_GRACE: u64 = 30;

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// No `Debug`: it holds the user key and the tokens.
#[derive(Deserialize, Serialize, Clone, ZeroizeOnDrop)]
pub struct BwSessionData {
    expiry_ts: u64,
    /// When the password was given, which renewing the session doesn't change.
    /// None if it's from an agent that didn't keep track, before 0.9.0.
    #[serde(default)]
    login_ts: Option<u64>,
    pub email: String,
    pub server_url: String,
    pub auth: BwAuth,
    pub key: String,
}

impl BwSessionData {
    fn new(crypt: &BwCrypt, email: &str, server_url: &str, auth: &BwAuth) -> Result<Self> {
        let key = crypt.export();

        Ok(Self {
            expiry_ts: Self::expiry(auth)?,
            login_ts: Some(now()?),
            email: email.to_string(),
            server_url: server_url.to_string(),
            auth: auth.clone(),
            key,
        })
    }

    /// When to renew the session: a bit before the access token expires.
    fn expiry(auth: &BwAuth) -> Result<u64> {
        Ok(now()?.saturating_add(auth.expires_in).saturating_sub(BW_SESSION_GRACE))
    }

    pub fn expired(&self) -> Result<bool> {
        Ok(now()? > self.expiry_ts)
    }

    /// How long ago the password was given.
    pub fn age(&self) -> Result<Duration> {
        let now = now()?;

        Ok(Duration::from_secs(now.saturating_sub(self.login_ts.unwrap_or(now))))
    }

    /// The same session, with what renewing it returned.
    pub fn renewed(&self, auth: BwAuth) -> Result<Self> {
        let mut renewed = self.clone();
        renewed.expiry_ts = Self::expiry(&auth)?;
        renewed.auth = auth;

        Ok(renewed)
    }
}

pub struct BwSession {
    inner: BwSessionData,
    crypt: BwCrypt,
}

impl Deref for BwSession {
    type Target = BwSessionData;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl FromStr for BwSession {
    type Err = crate::error::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let inner: BwSessionData = match serde_json::from_str(s) {
            Ok(v) => v,
            Err(e) => {
                info!("unable to deserialize session data ({e})");
                return Err(crate::error::Error::Serialization(e));
            }
        };

        let crypt = match BwCrypt::from_encoded_key(&inner.key) {
            Ok(v) => v,
            Err(e) => {
                error!("Unable to load key from session data ({e})");
                return Err(e);
            }
        };

        Ok(Self { inner, crypt })
    }
}

impl TryFrom<BwSessionData> for BwSession {
    type Error = Error;

    fn try_from(data: BwSessionData) -> std::result::Result<Self, Self::Error> {
        let crypt = match BwCrypt::from_encoded_key(&data.key) {
            Ok(v) => v,
            Err(e) => {
                error!("Unable to load key from session data ({e})");
                return Err(e);
            }
        };

        Ok(Self { inner: data, crypt })
    }
}

impl BwSession {
    /// Log in with the password. The session does without it from then on.
    pub fn log_in(email: &str, server_url: &str, password: &str) -> Result<Self> {
        let auth = BwApi::new(email, server_url)?.auth(password)?;

        Self::from_login(email, server_url, password, &auth)
    }

    /// The session of a login the server accepted, which returned `auth`.
    pub fn from_login(email: &str, server_url: &str, password: &str, auth: &BwAuth) -> Result<Self> {
        let crypt = BwCrypt::from_password(email, password, auth)?;

        let inner = BwSessionData::new(&crypt, email, server_url, auth)?;

        Ok(Self { inner, crypt })
    }

    pub fn decrypt<S>(&self, input: S) -> Result<Vec<u8>>
    where
        S: AsRef<str>,
    {
        self.crypt.decrypt(input)
    }

    pub fn encrypt<S>(&self, input: S) -> Result<String>
    where
        S: AsRef<str>,
    {
        self.crypt.encrypt(input)
    }

    /// Read one field of an item, however the item is stored. None if the item
    /// doesn't have that field.
    pub fn read(&self, cipher: &BwCipher, field: BwField) -> Result<Option<Zeroizing<String>>> {
        let value = if let BwCipherData::Sealed(data) = &cipher.data {
            self.crypt.unseal_field(cipher.key.as_deref(), data, field)?
        } else {
            cipher
                .encrypted_field(field)
                .map(|value| self.decrypt_field(cipher, value))
                .transpose()?
        };

        // Some clients store a login field left blank as an empty string. It's
        // no more there than a missing one: an empty TOTP secret even has codes.
        Ok(value.filter(|value| !(field.is_optional() && value.is_empty())))
    }

    /// Decrypt a value of an item that isn't sealed.
    pub fn decrypt_field(&self, cipher: &BwCipher, value: &str) -> Result<Zeroizing<String>> {
        self.crypt.decrypt_field(cipher.key.as_deref(), value)
    }

    /// The name of a folder. Folders aren't sealed, whatever the account.
    pub fn folder_name(&self, folder: &BwFolder) -> Result<Zeroizing<String>> {
        self.crypt.decrypt_field(None, &folder.name)
    }

    /// Whether the account has V2 encryption, where an item is sealed as a
    /// whole instead of field by field.
    #[must_use]
    pub fn is_v2(&self) -> bool {
        self.crypt.is_v2()
    }

    /// The id of the account's key, None for one of a kind that has no id.
    #[must_use]
    pub fn key_id(&self) -> Option<String> {
        self.crypt.key_id()
    }

    /// Seal a new item. Returns its key, encrypted, and the sealed item.
    pub fn seal(&self, content: ItemContentV1) -> Result<(String, String)> {
        self.crypt.seal(content)
    }

    /// The current code of a login's [`BwField::Totp`].
    pub fn totp_code<S>(totp: S) -> Result<String>
    where
        S: AsRef<str>,
    {
        BwCrypt::totp_code(totp.as_ref())
    }

    #[must_use]
    pub fn export_key(&self) -> String {
        self.crypt.export()
    }
}
