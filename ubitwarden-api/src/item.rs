//! What a vault item holds, as the Bitwarden clients seal it on an account
//! with V2 encryption.
//!
//! A V1 account's items have each field encrypted on its own. On a V2 account
//! the clients seal a whole item, name included, into one "blob": a
//! [`DataEnvelope`] under a key of its own, which the item's key wraps. The
//! server only passes it along, as the JSON of a [`SealedItem`].
//!
//! The types follow `CipherBlobV1` in Bitwarden's sdk-internal
//! (`crates/bitwarden-vault/src/cipher/blob`), limited to what we read. The
//! rest of a blob is skipped, so we can't write back an item we read: it would
//! lose what we skipped.

use bitwarden_crypto::{
    EncString, KeySlotIds, KeyStoreContext, generate_versioned_sealable,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use derive_more::Display;
use serde::{Deserialize, Serialize};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// The only layout of [`SealedItem`] there is so far.
const FORMAT_VERSION: u64 = 1;

/// The key that tells a sealed item's `data` from anything else. The clients
/// and the server look for the same one.
const FORMAT_VERSION_KEY: &str = "format_version";

/// A field of an item, displayed the way an error message names it.
#[derive(Display, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwField {
    #[display("name")]
    Name,
    #[display("username")]
    Username,
    #[display("password")]
    Password,
    #[display("totp")]
    Totp,
    #[display("public key")]
    PublicKey,
    #[display("private key")]
    PrivateKey,
    #[display("notes")]
    Notes,
}

impl BwField {
    /// Whether an item of the right type can go without this field.
    #[must_use]
    pub fn is_optional(self) -> bool {
        matches!(self, Self::Username | Self::Password | Self::Totp | Self::Notes)
    }
}

/// Whether an item's `data` is a sealed item.
#[must_use]
pub fn is_sealed(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data).is_ok_and(|json| json.get(FORMAT_VERSION_KEY).is_some())
}

#[derive(Serialize, Deserialize)]
struct SealedItem {
    format_version: u64,
    /// The key of the envelope, encrypted with the item's key.
    wrapped_cek: EncString,
    envelope: DataEnvelope,
}

impl SealedItem {
    fn parse(data: &str) -> Result<Self> {
        let json: serde_json::Value = serde_json::from_str(data)?;

        // Before the rest, which another version is free to change.
        match json.get(FORMAT_VERSION_KEY).and_then(serde_json::Value::as_u64) {
            Some(FORMAT_VERSION) => Ok(serde_json::from_value(json)?),
            version => Err(Error::UnsupportedItemFormat(
                version.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
            )),
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ItemContentV1 {
    name: String,
    /// Any item can have some. In a secure note, they're what it's about.
    notes: Option<String>,
    /// Wipes itself.
    #[zeroize(skip)]
    type_data: TypeDataV1,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase")]
enum TypeDataV1 {
    Login(LoginV1),
    SshKey(SshKeyV1),
    SecureNote(SecureNoteV1),
    /// Cards and so on, which we list but don't read.
    #[serde(other)]
    Other,
}

#[derive(Serialize, Deserialize, PartialEq, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct LoginV1 {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct SshKeyV1 {
    private_key: String,
    public_key: String,
    fingerprint: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct SecureNoteV1 {
    /// Always 0, the only type there is.
    #[serde(default)]
    secure_note_type: u8,
}

/// `generate_versioned_sealable` asks for a `Debug`, which mustn't show what
/// the item holds.
impl std::fmt::Debug for ItemContentV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemContentV1").finish_non_exhaustive()
    }
}

impl SealableData for ItemContentV1 {}

generate_versioned_sealable!(
    ItemContentVersions,
    DataEnvelopeNamespace::VaultItem,
    [ItemContentV1 => "1"]
);

impl ItemContentV1 {
    #[must_use]
    pub fn ssh_key(name: &str, private_key: &str, public_key: &str, fingerprint: &str) -> Self {
        Self {
            name: name.to_string(),
            notes: None,
            type_data: TypeDataV1::SshKey(SshKeyV1 {
                private_key: private_key.to_string(),
                public_key: public_key.to_string(),
                fingerprint: fingerprint.to_string(),
            }),
        }
    }

    #[must_use]
    pub fn secure_note(name: &str, text: &str) -> Self {
        Self {
            name: name.to_string(),
            notes: Some(text.to_string()),
            type_data: TypeDataV1::SecureNote(SecureNoteV1 { secure_note_type: 0 }),
        }
    }

    /// Open a sealed item with its key.
    pub fn unseal<Ids: KeySlotIds>(
        data: &str,
        item_key: Ids::Symmetric,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<Self> {
        let sealed = SealedItem::parse(data)?;

        let ItemContentVersions::ItemContentV1(content) =
            sealed.envelope.unseal_with_wrapping_key(&item_key, &sealed.wrapped_cek, ctx)?;

        Ok(content)
    }

    /// Seal an item with its key, into what goes in the item's `data`.
    pub fn seal<Ids: KeySlotIds>(self, item_key: Ids::Symmetric, ctx: &mut KeyStoreContext<Ids>) -> Result<String> {
        let (envelope, wrapped_cek) =
            DataEnvelope::seal_with_wrapping_key(ItemContentVersions::from(self), &item_key, ctx)?;

        Ok(serde_json::to_string(&SealedItem {
            format_version: FORMAT_VERSION,
            wrapped_cek,
            envelope,
        })?)
    }

    /// One field, or None if the item doesn't have it.
    #[must_use]
    pub fn field(&self, field: BwField) -> Option<Zeroizing<String>> {
        let value = match (field, &self.type_data) {
            (BwField::Name, _) => Some(&self.name),
            (BwField::Notes, _) => self.notes.as_ref(),
            (BwField::Username, TypeDataV1::Login(login)) => login.username.as_ref(),
            (BwField::Password, TypeDataV1::Login(login)) => login.password.as_ref(),
            (BwField::Totp, TypeDataV1::Login(login)) => login.totp.as_ref(),
            (BwField::PublicKey, TypeDataV1::SshKey(ssh)) => Some(&ssh.public_key),
            (BwField::PrivateKey, TypeDataV1::SshKey(ssh)) => Some(&ssh.private_key),
            _ => None,
        };

        value.cloned().map(Zeroizing::new)
    }
}
