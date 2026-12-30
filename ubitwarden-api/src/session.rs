use std::{
    fmt,
    ops::Deref,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use log::{error, info};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    api_types::{BwAuth, BwCipher, BwCipherData},
    credentials::BwCredentials,
    crypto::BwCrypt,
    error::{Error, Result},
    item::{BwField, ItemContentV1},
};

const BW_SESSION_GRACE: u64 = 30;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct BwSessionData {
    expiry_ts: u64,
    pub email: String,
    pub server_url: String,
    pub auth: BwAuth,
    pub key: String,
}

impl BwSessionData {
    pub fn new(crypt: &BwCrypt, creds: &BwCredentials, auth: &BwAuth) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

        // added a grace period so we have to re-auth
        let expiry_ts = now.saturating_add(auth.expires_in).saturating_sub(BW_SESSION_GRACE);

        let key = crypt.export();

        Ok(Self {
            expiry_ts,
            email: creds.email.clone(),
            server_url: creds.server_url.clone(),
            auth: auth.clone(),
            key,
        })
    }

    pub fn expired(&self) -> Result<bool> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        Ok(now > self.expiry_ts)
    }
}

pub struct BwSession {
    inner: BwSessionData,
    crypt: BwCrypt,
}

impl fmt::Display for BwSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match serde_json::to_string(&self.inner) {
            Ok(v) => v,
            Err(e) => {
                log::error!("serde error {e}");
                return Err(fmt::Error);
            }
        };
        write!(f, "{s}")
    }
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
    pub fn new(creds: &BwCredentials, auth: &BwAuth) -> Result<Self> {
        let crypt = BwCrypt::from_password(&creds.email, &creds.password, auth)?;

        let inner = BwSessionData::new(&crypt, creds, auth)?;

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

    pub fn expired(&self) -> Result<bool> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        Ok(now > self.expiry_ts)
    }

    #[must_use]
    pub fn export_key(&self) -> String {
        self.crypt.export()
    }
}
