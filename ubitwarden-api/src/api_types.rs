use bitwarden_crypto::Kdf;
use derive_more::Display;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use zeroize::ZeroizeOnDrop;

use crate::{
    crypto::build_kdf,
    error::Result,
    item::{BwField, ItemContentV1, is_sealed},
    session::BwSession,
};

/// No `Debug`: it holds the tokens.
#[derive(Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct BwAuth {
    // A session stored by 0.6.8 or older has the iterations alone: only PBKDF2
    // was supported, which is type 0.
    #[serde(rename = "Kdf", default)]
    pub kdf_type: u8,
    #[serde(rename = "KdfIterations")]
    pub kdf_iterations: u32,
    #[serde(rename = "KdfMemory", default)]
    pub kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism", default)]
    pub kdf_parallelism: Option<u32>,
    #[serde(rename = "Key")]
    pub key: String,
    pub access_token: String,
    /// Gets a new access token without the password. The agent keeps it to
    /// itself: the sessions it hands out don't have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub expires_in: u64,
    pub token_type: String,
    pub scope: String,
}

impl BwAuth {
    pub fn kdf(&self) -> Result<Kdf> {
        build_kdf(
            self.kdf_type,
            self.kdf_iterations,
            self.kdf_memory,
            self.kdf_parallelism,
        )
    }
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
    #[serde(rename = "kdf", default)]
    pub kdf_type: u8,
    #[serde(rename = "kdfIterations")]
    pub kdf_iterations: u32,
    #[serde(rename = "kdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(rename = "kdfParallelism")]
    pub kdf_parallelism: Option<u32>,
}

impl BwPreLogin {
    pub fn kdf(&self) -> Result<Kdf> {
        build_kdf(
            self.kdf_type,
            self.kdf_iterations,
            self.kdf_memory,
            self.kdf_parallelism,
        )
    }
}

#[derive(Debug, Deserialize)]
pub struct BwSync {
    pub ciphers: Vec<BwCipher>,
    pub profile: BwProfile,
}

#[derive(Display, Debug, Clone, Copy, PartialEq, Eq, Deserialize_repr, Serialize_repr)]
#[repr(u8)]
pub enum BwCipherType {
    Login = 1,
    Note = 2,
    Card = 3,
    Identity = 4,
    Ssh = 5,
    BankAccount = 6,
    DriversLicense = 7,
    Passport = 8,
    /// One newer than this list, so that a single such item doesn't cost us the
    /// whole vault.
    #[serde(other)]
    Unknown = 0,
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
/// What's particular to a secure note, which isn't much: its text is in the
/// cipher's `notes`, where any other type can have some too.
#[derive(Debug, Deserialize, Serialize)]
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

/// A folder of the personal vault. They aren't nested: the Bitwarden clients only
/// show one named `a/b` as `b` inside `a`, if that exists.
#[derive(Debug, Deserialize)]
pub struct BwFolder {
    pub id: String,
    /// Encrypted. [`BwSession::folder_name`] reads it.
    pub name: String,
}

/// Body of `POST /api/folders`.
#[derive(Debug, Serialize)]
pub struct BwNewFolder {
    name: String,
}

impl BwNewFolder {
    /// Its name is encrypted with the user key, on a V2 account as well.
    pub fn new(session: &BwSession, name: &str) -> Result<Self> {
        Ok(Self {
            name: session.encrypt(name)?,
        })
    }
}

/// Body of `POST /api/ciphers` for a new item in the personal vault.
///
/// It's written the way the Bitwarden clients do for the account at hand: each
/// string encrypted with the user key on a V1 account, the whole item sealed
/// under a key of its own on a V2 one.
#[derive(Debug, Serialize)]
pub struct BwNewCipher {
    #[serde(rename = "type")]
    cipher_type: BwCipherType,
    /// The id of the user whose key encrypted the item. The web vault sends it
    /// since 2025.6, Vaultwarden up to 1.37 refuses an item without it, and
    /// the official server ignores it.
    #[serde(rename = "encryptedFor")]
    encrypted_for: String,
    /// The id of the key that encrypted the item, so the server can refuse one
    /// the account no longer has: nobody could read the item.
    #[serde(rename = "encryptedByKeyId", skip_serializing_if = "Option::is_none")]
    encrypted_by_key_id: Option<String>,
    #[serde(rename = "folderId", skip_serializing_if = "Option::is_none")]
    folder_id: Option<String>,
    favorite: bool,
    reprompt: u8,
    #[serde(flatten)]
    content: NewContent,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum NewContent {
    SshKey {
        name: String,
        #[serde(rename = "sshKey")]
        ssh_key: BwSshKey,
    },
    Note {
        name: String,
        notes: String,
        #[serde(rename = "secureNote")]
        secure_note: BwNote,
    },
    Sealed {
        key: String,
        data: String,
    },
}

impl BwNewCipher {
    /// Encrypt a new SSH key item. The keys are in OpenSSH format and the
    /// fingerprint is the `SHA256:` one, as the Bitwarden clients store them.
    pub fn ssh_key(
        session: &BwSession,
        user_id: &str,
        name: &str,
        private_key: &str,
        public_key: &str,
        fingerprint: &str,
    ) -> Result<Self> {
        let content = if session.is_v2() {
            NewContent::sealed(
                session,
                ItemContentV1::ssh_key(name, private_key, public_key, fingerprint),
            )?
        } else {
            NewContent::SshKey {
                name: session.encrypt(name)?,
                ssh_key: BwSshKey {
                    key_fingerprint: session.encrypt(fingerprint)?,
                    private_key: session.encrypt(private_key)?,
                    public_key: session.encrypt(public_key)?,
                },
            }
        };

        Ok(Self::with(session, user_id, BwCipherType::Ssh, content))
    }

    /// Encrypt a new secure note.
    pub fn note(session: &BwSession, user_id: &str, name: &str, text: &str) -> Result<Self> {
        let content = if session.is_v2() {
            NewContent::sealed(session, ItemContentV1::secure_note(name, text))?
        } else {
            NewContent::Note {
                name: session.encrypt(name)?,
                notes: session.encrypt(text)?,
                secure_note: BwNote { note_type: Some(0) },
            }
        };

        Ok(Self::with(session, user_id, BwCipherType::Note, content))
    }

    /// Put it in the folder with this id, rather than in none.
    #[must_use]
    pub fn in_folder(mut self, folder_id: Option<String>) -> Self {
        self.folder_id = folder_id;
        self
    }

    fn with(session: &BwSession, user_id: &str, cipher_type: BwCipherType, content: NewContent) -> Self {
        Self {
            cipher_type,
            encrypted_for: user_id.to_string(),
            encrypted_by_key_id: session.key_id(),
            folder_id: None,
            favorite: false,
            reprompt: 0,
            content,
        }
    }
}

impl NewContent {
    fn sealed(session: &BwSession, content: ItemContentV1) -> Result<Self> {
        let (key, data) = session.seal(content)?;

        Ok(Self::Sealed { key, data })
    }
}

#[derive(Debug)]
pub enum BwCipherData {
    Login(BwLogin),
    Note(BwNote),
    Card(BwCard),
    Identity(BwIdentity),
    Ssh(BwSshKey),
    /// Any of the above on a V2 account, name included, as the JSON of a sealed
    /// item. [`BwSession::read`] opens it.
    Sealed(String),
    /// A type we list without reading what's in it.
    Other,
}

#[derive(Debug, Deserialize)]
pub struct BwCipherField {
    /// Null when left empty.
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub field_type: u64,
    /// Null when left empty, and for a field linked to another.
    pub value: Option<String>,
}

/// Wire format of a cipher as returned by `/api/ciphers` and `/api/sync`.
///
/// The server sends the type-specific payload in a sibling key named after the
/// type (`login`, `secureNote`, ...) rather than in a single `data` object, so
/// the useful one is picked out by the `type` discriminant.
#[derive(Debug, Deserialize)]
struct BwCipherWire {
    id: String,
    /// Null for a sealed item, which has its name inside.
    name: Option<String>,
    /// Likewise.
    notes: Option<String>,
    /// The item's own key, encrypted with the user key, or with its
    /// organization's.
    key: Option<String>,
    #[serde(rename = "organizationId")]
    organization_id: Option<String>,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    /// A sealed item, as a string. Some servers also send the fields of the
    /// others in here, as an object.
    data: Option<serde_json::Value>,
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

    fn try_from(wire: BwCipherWire) -> std::result::Result<Self, Self::Error> {
        let data = match (wire.data, wire.cipher_type) {
            (Some(serde_json::Value::String(data)), _) if is_sealed(&data) => Some(BwCipherData::Sealed(data)),
            (_, BwCipherType::Login) => wire.login.map(BwCipherData::Login),
            (_, BwCipherType::Note) => wire.secure_note.map(BwCipherData::Note),
            (_, BwCipherType::Card) => wire.card.map(BwCipherData::Card),
            (_, BwCipherType::Identity) => wire.identity.map(BwCipherData::Identity),
            (_, BwCipherType::Ssh) => wire.ssh_key.map(BwCipherData::Ssh),
            (
                _,
                BwCipherType::BankAccount
                | BwCipherType::DriversLicense
                | BwCipherType::Passport
                | BwCipherType::Unknown,
            ) => Some(BwCipherData::Other),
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
            notes: wire.notes,
            key: wire.key,
            organization_id: wire.organization_id,
            folder_id: wire.folder_id,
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
    pub name: Option<String>,
    pub notes: Option<String>,
    pub key: Option<String>,
    pub organization_id: Option<String>,
    /// The folder the user has it in, None for no folder.
    pub folder_id: Option<String>,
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

    /// One field, still encrypted, of an item that isn't sealed.
    pub(crate) fn encrypted_field(&self, field: BwField) -> Option<&str> {
        let value = match (field, &self.data) {
            (BwField::Name, _) => self.name.as_ref(),
            (BwField::Notes, _) => self.notes.as_ref(),
            (BwField::Username, BwCipherData::Login(login)) => login.username.as_ref(),
            (BwField::Password, BwCipherData::Login(login)) => login.password.as_ref(),
            (BwField::Totp, BwCipherData::Login(login)) => login.totp.as_ref(),
            (BwField::PublicKey, BwCipherData::Ssh(ssh)) => Some(&ssh.public_key),
            (BwField::PrivateKey, BwCipherData::Ssh(ssh)) => Some(&ssh.private_key),
            _ => None,
        };

        value.map(String::as_str)
    }

    /// A custom field by its name. A sealed item has its own inside, which
    /// aren't read yet.
    pub fn field_by_name<S>(&self, session: &BwSession, name: S) -> Option<&BwCipherField>
    where
        S: AsRef<str>,
    {
        for f in &self.fields {
            if let Some(encrypted_name) = &f.name
                && let Ok(field_name) = session.decrypt_field(self, encrypted_name)
                && *field_name == name.as_ref()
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

    use super::{BwAuth, BwCipher, BwCipherData, BwCipherType, BwFolder, BwNewCipher, BwNewFolder};
    use crate::{
        error::{Error, Result},
        item::BwField,
        session::BwSession,
    };

    /// Items the web vault 2026.11.5 made on throwaway accounts, one V1 and one
    /// V2, the way Vaultwarden 1.38.0 returns them.
    const WEB_VAULT: &str = include_str!("testdata/web_vault_2026.11.5.json");

    fn session_with_key(key: &str) -> Result<BwSession> {
        let data = serde_json::json!({
            "expiry_ts": 0,
            "email": "user@example.com",
            "server_url": "https://bw.example.com",
            "auth": BwAuth::default(),
            "key": key,
        });

        BwSession::from_str(&data.to_string())
    }

    fn session_with(algorithm: SymmetricKeyAlgorithm) -> Result<BwSession> {
        session_with_key(&String::from(SymmetricCryptoKey::make(algorithm).to_base64()))
    }

    fn session() -> Result<BwSession> {
        session_with(SymmetricKeyAlgorithm::Aes256CbcHmac)
    }

    /// One of the web vault's accounts: its session and its items.
    fn web_vault(account: &str) -> Result<(BwSession, Vec<BwCipher>)> {
        let mut json: serde_json::Value = serde_json::from_str(WEB_VAULT)?;
        let mut take = |what: &str| {
            json.pointer_mut(&format!("/{account}/{what}"))
                .map_or_default(serde_json::Value::take)
        };

        let session = session_with_key(take("userKey").as_str().unwrap_or_default())?;

        Ok((session, serde_json::from_value(take("ciphers"))?))
    }

    fn read(session: &BwSession, cipher: &BwCipher, field: BwField) -> Result<Option<String>> {
        Ok(session.read(cipher, field)?.map(|value| value.to_string()))
    }

    #[test]
    fn reads_what_the_web_vault_writes() -> Result<()> {
        for (account, v2) in [("v1", false), ("v2", true)] {
            let (session, ciphers) = web_vault(account)?;
            assert_eq!(session.is_v2(), v2);
            assert_eq!(ciphers.len(), 3);

            for cipher in &ciphers {
                // Both give an item its own key, only V2 seals it.
                assert!(cipher.key.is_some(), "{account}");
                assert_eq!(matches!(cipher.data, BwCipherData::Sealed(_)), v2);
                assert_eq!(cipher.name.is_none(), v2);

                let read = |field| read(&session, cipher, field);

                let (name, username, password, totp) = match cipher.cipher_type {
                    BwCipherType::Ssh => ("web ssh", None, None, None),
                    BwCipherType::Note => ("web note", None, None, None),
                    _ => (
                        "web login é",
                        Some("joe@web"),
                        Some("p@ss \"wörd\""),
                        Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
                    ),
                };

                assert_eq!(read(BwField::Name)?.as_deref(), Some(name));
                assert_eq!(read(BwField::Username)?.as_deref(), username);
                assert_eq!(read(BwField::Password)?.as_deref(), password);
                assert_eq!(read(BwField::Totp)?.as_deref(), totp);

                let is_note = matches!(cipher.cipher_type, BwCipherType::Note);
                assert_eq!(read(BwField::Notes)?.as_deref(), is_note.then_some("hello"));

                let public_key = read(BwField::PublicKey)?;
                let private_key = read(BwField::PrivateKey)?;

                if matches!(cipher.cipher_type, BwCipherType::Ssh) {
                    assert!(public_key.is_some_and(|k| k.starts_with("ssh-ed25519 AAAA")));
                    assert!(private_key.is_some_and(|k| k.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")));
                } else {
                    assert_eq!((public_key, private_key), (None, None));
                }
            }
        }

        Ok(())
    }

    #[test]
    fn another_accounts_key_reads_nothing() -> Result<()> {
        let (_, ciphers) = web_vault("v2")?;

        for algorithm in [SymmetricKeyAlgorithm::Aes256CbcHmac, SymmetricKeyAlgorithm::XChaCha20Poly1305] {
            let session = session_with(algorithm)?;

            for cipher in &ciphers {
                assert!(session.read(cipher, BwField::Name).is_err());
            }
        }

        Ok(())
    }

    /// What a server returns for `cipher` once it's stored.
    fn stored(cipher: &BwNewCipher) -> Result<BwCipher> {
        let mut json = serde_json::to_value(cipher)?;

        if let Some(object) = json.as_object_mut() {
            object.insert("id".into(), "id".into());
        }

        Ok(serde_json::from_value(json)?)
    }

    #[test]
    fn new_ssh_key_is_sealed_on_a_v2_account_only() -> Result<()> {
        for (algorithm, v2) in [
            (SymmetricKeyAlgorithm::Aes256CbcHmac, false),
            (SymmetricKeyAlgorithm::XChaCha20Poly1305, true),
        ] {
            let session = session_with(algorithm)?;

            let new = BwNewCipher::ssh_key(&session, "user-id", "github", "PRIVATE", "PUBLIC", "SHA256:abc")?;
            let json = serde_json::to_value(&new)?;

            assert_eq!(json.get("encryptedFor").and_then(|v| v.as_str()), Some("user-id"));
            assert_eq!(json.get("type"), Some(&5.into()));

            for (key, sealed) in [("data", true), ("key", true), ("name", false), ("sshKey", false)] {
                assert_eq!(json.get(key).is_some(), sealed == v2, "{key}, v2: {v2}");
            }

            let cipher = stored(&new)?;

            for (field, plain) in [
                (BwField::Name, "github"),
                (BwField::PrivateKey, "PRIVATE"),
                (BwField::PublicKey, "PUBLIC"),
            ] {
                assert_eq!(read(&session, &cipher, field)?.as_deref(), Some(plain));
            }
        }

        Ok(())
    }

    /// One made by the web vault and one of ours have to look the same.
    #[test]
    fn a_new_note_is_like_the_web_vaults() -> Result<()> {
        for account in ["v1", "v2"] {
            let (session, ciphers) = web_vault(account)?;

            let text = "line one\n\n  é \"two\"\n";
            let new = BwNewCipher::note(&session, "user-id", "fit/a note", text)?;
            let json = serde_json::to_value(&new)?;
            let cipher = stored(&new)?;

            assert_eq!(json.get("type"), Some(&2.into()));
            assert_eq!(read(&session, &cipher, BwField::Name)?.as_deref(), Some("fit/a note"));
            assert_eq!(read(&session, &cipher, BwField::Notes)?.as_deref(), Some(text));

            let theirs = ciphers
                .iter()
                .find(|c| matches!(c.cipher_type, BwCipherType::Note))
                .ok_or(Error::LoginNotFound)?;

            assert_eq!(cipher.name.is_some(), theirs.name.is_some());
            assert_eq!(cipher.notes.is_some(), theirs.notes.is_some());

            let is_sealed = |c: &BwCipher| matches!(c.data, BwCipherData::Sealed(_));
            assert_eq!(
                (is_sealed(&cipher), is_sealed(theirs)),
                (session.is_v2(), session.is_v2())
            );

            if let (BwCipherData::Note(ours), BwCipherData::Note(theirs)) = (&cipher.data, &theirs.data) {
                assert_eq!(ours.note_type, theirs.note_type);
            }
        }

        Ok(())
    }

    #[test]
    fn a_new_item_is_in_the_folder_it_was_put_in() -> Result<()> {
        for account in ["v1", "v2"] {
            let (session, _) = web_vault(account)?;
            let new = || BwNewCipher::note(&session, "user-id", "name", "text");

            assert_eq!(stored(&new()?)?.folder_id, None);

            let in_folder = new()?.in_folder(Some("folder-id".to_string()));
            assert_eq!(stored(&in_folder)?.folder_id.as_deref(), Some("folder-id"));
        }

        Ok(())
    }

    #[test]
    fn a_folders_name_is_encrypted_with_the_user_key() -> Result<()> {
        for account in ["v1", "v2"] {
            let (session, _) = web_vault(account)?;

            let mut json = serde_json::to_value(BwNewFolder::new(&session, "fit/é")?)?;
            assert!(!json.to_string().contains("fit"));

            if let Some(object) = json.as_object_mut() {
                object.insert("id".into(), "id".into());
            }

            let folder: BwFolder = serde_json::from_value(json)?;
            assert_eq!(*session.folder_name(&folder)?, "fit/é");

            let other = session_with(SymmetricKeyAlgorithm::Aes256CbcHmac)?;
            assert!(other.folder_name(&folder).is_err());
        }

        Ok(())
    }

    #[test]
    fn a_new_item_names_its_key_the_way_the_web_vault_does() -> Result<()> {
        // What the web vault registered these two accounts' keys as.
        for (account, key_id) in [
            ("v1", "9f3018d34c4f4de3c603f9086e9358c4"),
            ("v2", "95527f9c4a0b1c3cfc9eaf46321c07db"),
        ] {
            let (session, _) = web_vault(account)?;

            let new = BwNewCipher::ssh_key(&session, "user-id", "github", "PRIVATE", "PUBLIC", "SHA256:abc")?;
            let json = serde_json::to_value(&new)?;

            assert_eq!(json.get("encryptedByKeyId").and_then(|v| v.as_str()), Some(key_id));
        }

        Ok(())
    }

    #[test]
    fn a_blank_login_field_is_a_missing_one() -> Result<()> {
        let login_without = |field: &str| {
            let value = |name: &str, value: &str| {
                if name == field {
                    String::new()
                } else {
                    value.to_string()
                }
            };

            [
                ("username", value("username", "me")),
                ("password", value("password", "pw")),
                ("totp", value("totp", "JBSWY3DPEHPK3PXP")),
            ]
        };

        for (name, field) in [
            ("username", BwField::Username),
            ("password", BwField::Password),
            ("totp", BwField::Totp),
        ] {
            let v1 = session()?;
            let mut login = serde_json::Map::new();
            for (key, value) in login_without(name) {
                login.insert(key.into(), v1.encrypt(value)?.into());
            }
            let fields = serde_json::json!({"id": "id", "type": 1, "name": v1.encrypt("")?, "login": login});

            let v2 = session_with(SymmetricKeyAlgorithm::XChaCha20Poly1305)?;
            let mut login = serde_json::Map::from_iter([("type".to_string(), "login".into())]);
            for (key, value) in login_without(name) {
                login.insert(key.into(), value.into());
            }
            let (key, data) = v2.seal(serde_json::from_value(
                serde_json::json!({"name": "", "notes": "not read", "typeData": login}),
            )?)?;
            let sealed = serde_json::json!({"id": "id", "type": 1, "name": null, "key": key, "data": data});

            for (session, json) in [(v1, fields), (v2, sealed)] {
                let cipher: BwCipher = serde_json::from_value(json)?;

                for other in [BwField::Username, BwField::Password, BwField::Totp] {
                    assert_eq!(
                        read(&session, &cipher, other)?.is_none(),
                        other == field,
                        "{name}, {other}"
                    );
                }

                // A blank name is still a name we could read.
                assert_eq!(read(&session, &cipher, BwField::Name)?.as_deref(), Some(""));
            }
        }

        Ok(())
    }

    #[test]
    fn a_format_we_dont_know_is_named_and_costs_one_item() -> Result<()> {
        let (session, _) = web_vault("v2")?;

        let cipher: BwCipher = serde_json::from_value(serde_json::json!({
            "id": "id", "name": null, "type": 1, "data": r#"{"format_version":9,"what":"ever"}"#,
        }))?;

        assert!(matches!(
            session.read(&cipher, BwField::Name),
            Err(Error::UnsupportedItemFormat(version)) if version == "9"
        ));

        Ok(())
    }

    #[test]
    fn unusual_items_dont_break_the_listing() -> Result<()> {
        let session = session()?;
        let name = session.encrypt("item")?;

        for (what, json) in [
            (
                "a type we don't read",
                serde_json::json!({"type": 6, "bankAccount": {}}),
            ),
            ("a type we don't know", serde_json::json!({"type": 42})),
            (
                "older servers' data",
                serde_json::json!({"type": 2, "secureNote": {}, "data": {"name": "x"}}),
            ),
            (
                "the official server's data",
                serde_json::json!({"type": 2, "secureNote": {}, "data": "{\"Name\":\"x\"}"}),
            ),
            (
                "a linked field",
                serde_json::json!({"type": 2, "secureNote": {}, "fields": [{"type": 3, "name": null, "value": null}]}),
            ),
        ] {
            let mut json = json;
            if let Some(object) = json.as_object_mut() {
                object.insert("id".into(), "id".into());
                object.insert("name".into(), name.clone().into());
            }

            let cipher: BwCipher = serde_json::from_value(json)?;
            assert_eq!(
                read(&session, &cipher, BwField::Name)?.as_deref(),
                Some("item"),
                "{what}"
            );
        }

        Ok(())
    }

    #[test]
    fn a_session_from_an_older_ubw_means_pbkdf2() -> Result<()> {
        let auth: BwAuth = serde_json::from_value(serde_json::json!({
            "KdfIterations": 600_000, "Key": "", "access_token": "", "expires_in": 0, "token_type": "", "scope": "",
        }))?;

        assert!(matches!(auth.kdf()?, bitwarden_crypto::Kdf::PBKDF2 { iterations } if iterations.get() == 600_000));

        Ok(())
    }

    #[test]
    fn new_ssh_key_cipher_matches_the_wire_format() -> Result<()> {
        let session = session()?;

        let cipher = BwNewCipher::ssh_key(&session, "user-id", "github", "PRIVATE", "PUBLIC", "SHA256:abc")?;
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
