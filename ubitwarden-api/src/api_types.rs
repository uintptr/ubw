use derive_more::Display;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use zeroize::ZeroizeOnDrop;

use crate::session::BwSession;

#[derive(Debug, Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct BwAuth {
    #[serde(rename = "KdfIterations")]
    pub kdf_iterations: u32,
    #[serde(rename = "Key")]
    pub key: String,
    pub access_token: String,
    pub expires_in: u64,
    pub token_type: String,
    pub scope: String,
}

#[derive(Debug, Deserialize, ZeroizeOnDrop)]
pub struct BwProfile {
    pub email: String,
    pub premium: bool,
    pub key: String,
    #[serde(rename = "privateKey")]
    pub private_key: String,
}

#[derive(Debug, Deserialize)]
pub struct BwPreLogin {
    #[serde(rename = "kdfIterations")]
    pub kdf_iterations: u32,
}

#[derive(Debug, Deserialize)]
pub struct BwSync {
    pub ciphers: Vec<BwCipher>,
    pub profile: BwProfile,
}

#[derive(Display, Debug, Clone, Copy, Deserialize_repr, Serialize_repr)]
#[repr(u8)]
pub enum BwCipherType {
    Login = 1,
    Note = 2,
    Card = 3,
    Identity = 4,
    Ssh = 5,
}

//
// type = 1
//
#[derive(Debug, Deserialize)]
pub struct BwLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(rename = "passwordRevisionDate")]
    pub password_revision_date: Option<String>,
    #[serde(rename = "autofillOnPageLoad")]
    pub autofill_on_page_load: Option<bool>,
    pub uri: Option<String>,
    //pub uris: Option<Vec<serde_json::Value>>,
}

//
// type = 2
//
#[derive(Debug, Deserialize)]
pub struct BwNote {
    #[serde(rename = "type")]
    pub note_type: Option<u8>,
}

//
// type = 3
//
#[derive(Debug, Deserialize, ZeroizeOnDrop)]
pub struct BwCard {
    #[serde(rename = "cardholderName")]
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    #[serde(rename = "expMonth")]
    pub exp_month: Option<String>,
    #[serde(rename = "expYear")]
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

//
// type = 4
//
#[derive(Debug, Deserialize, ZeroizeOnDrop)]
pub struct BwIdentity {
    pub username: Option<String>,
    #[serde(rename = "firstName")]
    pub first_name: Option<String>,
    #[serde(rename = "lastName")]
    pub last_name: Option<String>,
    #[serde(rename = "middleName")]
    pub middle_name: Option<String>,
}

//
// type = 5
//
/// The key part of an SSH key item. Its name is the cipher's, as for every
/// other item type: the clients don't store one here.
#[derive(Debug, Deserialize, Serialize, ZeroizeOnDrop)]
pub struct BwSshKey {
    #[serde(rename = "keyFingerprint")]
    pub key_fingerprint: String,
    #[serde(rename = "privateKey")]
    pub private_key: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

/// Body of `POST /api/ciphers` for a new SSH key item in the personal vault.
///
/// Every string is encrypted with the user key, field by field, which is how
/// the Bitwarden clients write an item and how we read one back.
#[derive(Debug, Serialize)]
pub struct BwNewSshKeyCipher {
    #[serde(rename = "type")]
    cipher_type: BwCipherType,
    /// The id of the user whose key encrypted the item. The web vault sends it
    /// since 2025.6, Vaultwarden up to 1.37 refuses an item without it, and
    /// the official server ignores it.
    #[serde(rename = "encryptedFor")]
    encrypted_for: String,
    name: String,
    favorite: bool,
    reprompt: u8,
    #[serde(rename = "sshKey")]
    ssh_key: BwSshKey,
}

impl BwNewSshKeyCipher {
    /// Encrypt a new SSH key item. The keys are in OpenSSH format and the
    /// fingerprint is the `SHA256:` one, as the Bitwarden clients store them.
    pub fn new(
        session: &BwSession,
        user_id: &str,
        name: &str,
        private_key: &str,
        public_key: &str,
        fingerprint: &str,
    ) -> crate::error::Result<Self> {
        Ok(Self {
            cipher_type: BwCipherType::Ssh,
            encrypted_for: user_id.to_string(),
            name: session.encrypt(name)?,
            favorite: false,
            reprompt: 0,
            ssh_key: BwSshKey {
                key_fingerprint: session.encrypt(fingerprint)?,
                private_key: session.encrypt(private_key)?,
                public_key: session.encrypt(public_key)?,
            },
        })
    }
}

#[derive(Debug)]
pub enum BwCipherData {
    Login(BwLogin),
    Note(BwNote),
    Card(BwCard),
    Identity(BwIdentity),
    Ssh(BwSshKey),
}

#[derive(Debug, Deserialize)]
pub struct BwCipherField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: u64,
    pub value: String,
}

/// Wire format of a cipher as returned by `/api/ciphers` and `/api/sync`.
///
/// The server sends the type-specific payload in a sibling key named after the
/// type (`login`, `secureNote`, ...) rather than in a single `data` object, so
/// the useful one is picked out by the `type` discriminant.
#[derive(Debug, Deserialize)]
struct BwCipherWire {
    id: String,
    name: String,
    #[serde(rename = "deletedDate")]
    deleted_date: Option<String>,
    /// Vaultwarden 1.36 and later; older servers leave it out.
    #[serde(rename = "archivedDate")]
    archived_date: Option<String>,
    #[serde(rename = "type")]
    cipher_type: BwCipherType,
    fields: Option<Vec<BwCipherField>>,
    login: Option<BwLogin>,
    #[serde(rename = "secureNote")]
    secure_note: Option<BwNote>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<BwSshKey>,
}

impl TryFrom<BwCipherWire> for BwCipher {
    type Error = String;

    fn try_from(wire: BwCipherWire) -> Result<Self, Self::Error> {
        let data = match wire.cipher_type {
            BwCipherType::Login => wire.login.map(BwCipherData::Login),
            BwCipherType::Note => wire.secure_note.map(BwCipherData::Note),
            BwCipherType::Card => wire.card.map(BwCipherData::Card),
            BwCipherType::Identity => wire.identity.map(BwCipherData::Identity),
            BwCipherType::Ssh => wire.ssh_key.map(BwCipherData::Ssh),
        };

        let data = data.ok_or_else(|| {
            format!(
                "cipher {} has type {} but no matching payload",
                wire.id, wire.cipher_type
            )
        })?;

        Ok(Self {
            id: wire.id,
            name: wire.name,
            deleted_data: wire.deleted_date,
            archived_date: wire.archived_date,
            data,
            cipher_type: wire.cipher_type,
            fields: wire.fields.unwrap_or_default(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "BwCipherWire")]
pub struct BwCipher {
    pub id: String,
    pub name: String,
    pub deleted_data: Option<String>,
    pub archived_date: Option<String>,
    pub data: BwCipherData,
    pub cipher_type: BwCipherType,
    pub fields: Vec<BwCipherField>,
}

impl BwCipher {
    #[must_use]
    pub fn deleted(&self) -> bool {
        self.deleted_data.is_some()
    }

    /// Archived items stay in the vault, out of the way: kept, but not for
    /// everyday use.
    #[must_use]
    pub fn archived(&self) -> bool {
        self.archived_date.is_some()
    }

    pub fn field_by_name<S>(&self, session: &BwSession, name: S) -> Option<&BwCipherField>
    where
        S: AsRef<str>,
    {
        for f in &self.fields {
            if let Ok(encoded_name) = session.decrypt(&f.name)
                && let Ok(field_name) = TryInto::<String>::try_into(encoded_name)
                && field_name == name.as_ref()
            {
                return Some(f);
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::{BwAuth, BwCipher, BwNewSshKeyCipher};
    use crate::{error::Result, session::BwSession};

    fn session() -> Result<BwSession> {
        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);

        let data = serde_json::json!({
            "expiry_ts": 0,
            "email": "user@example.com",
            "server_url": "https://bw.example.com",
            "auth": BwAuth::default(),
            "key": String::from(key.to_base64()),
        });

        BwSession::from_str(&data.to_string())
    }

    #[test]
    fn new_ssh_key_cipher_matches_the_wire_format() -> Result<()> {
        let session = session()?;

        let cipher = BwNewSshKeyCipher::new(&session, "user-id", "github", "PRIVATE", "PUBLIC", "SHA256:abc")?;
        let json = serde_json::to_value(&cipher)?;
        let field = |path: &str| json.pointer(path).cloned().unwrap_or_default();

        assert_eq!(field("/type"), 5);
        assert_eq!(field("/encryptedFor"), "user-id");
        assert_eq!(field("/favorite"), false);
        assert_eq!(field("/reprompt"), 0);

        let mut ssh_fields: Vec<String> = field("/sshKey")
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys().cloned())
            .collect();
        ssh_fields.sort();
        assert_eq!(ssh_fields, ["keyFingerprint", "privateKey", "publicKey"]);

        for (path, plain) in [
            ("/name", "github"),
            ("/sshKey/privateKey", "PRIVATE"),
            ("/sshKey/publicKey", "PUBLIC"),
            ("/sshKey/keyFingerprint", "SHA256:abc"),
        ] {
            assert_eq!(
                session.decrypt(field(path).as_str().unwrap_or_default())?,
                plain.as_bytes()
            );
        }

        Ok(())
    }

    fn ssh_cipher(archived_date: Option<serde_json::Value>) -> Result<BwCipher> {
        let mut json = serde_json::json!({
            "id": "id",
            "name": "name",
            "deletedDate": null,
            "type": 5,
            "sshKey": {"keyFingerprint": "F", "privateKey": "PRIVATE", "publicKey": "PUBLIC"},
        });

        if let (Some(date), Some(object)) = (archived_date, json.as_object_mut()) {
            object.insert("archivedDate".into(), date);
        }

        Ok(serde_json::from_value(json)?)
    }

    #[test]
    fn archived_ciphers_are_told_apart() -> Result<()> {
        assert!(ssh_cipher(Some("2026-12-08T12:00:00.000000Z".into()))?.archived());
        assert!(!ssh_cipher(Some(serde_json::Value::Null))?.archived());

        // Servers older than Vaultwarden 1.36 don't send the field.
        assert!(!ssh_cipher(None)?.archived());

        Ok(())
    }
}
