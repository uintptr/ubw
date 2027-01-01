use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use log::error;
use ubitwarden::{api_types::BwCipher, item::BwField, session::BwSession};
use zeroize::Zeroizing;

#[derive(Args)]
pub struct IdArgs {
    /// cipher id
    #[arg(short, long)]
    pub id: String,
}

/// Shown in place of a name we couldn't read, so the entry is still listed.
pub const UNREADABLE: &str = "<unable to decrypt>";

/// Name a cipher as well as we can.
///
/// The name is encrypted with the same key as everything else, so it isn't
/// always readable, and then the id is all we have to go on.
fn describe(session: &BwSession, cipher: &BwCipher) -> String {
    match session.read(cipher, BwField::Name) {
        Ok(Some(name)) => format!("'{}' ({})", *name, cipher.id),
        Ok(None) | Err(_) => format!("cipher {}", cipher.id),
    }
}

/// Read one field of a cipher, saying which cipher and which field failed. None
/// if the cipher doesn't have that field.
///
/// An organization's items are encrypted with its key, which we don't hold.
pub fn read_field(session: &BwSession, cipher: &BwCipher, field: BwField) -> Result<Option<Zeroizing<String>>> {
    session.read(cipher, field).with_context(|| {
        let hint = if cipher.organization_id.is_some() {
            " (it belongs to an organization, which isn't supported yet)"
        } else {
            ""
        };

        format!("could not decrypt the {field} of {}{hint}", describe(session, cipher))
    })
}

/// The name to list a cipher under.
///
/// An unreadable one is logged and shown as such, so the entry is still listed.
#[must_use]
pub fn display_name(session: &BwSession, cipher: &BwCipher) -> Zeroizing<String> {
    match read_field(session, cipher, BwField::Name) {
        Ok(Some(name)) => name,
        Ok(None) => Zeroizing::new(UNREADABLE.to_string()),
        Err(e) => {
            error!("{e:#}");
            Zeroizing::new(UNREADABLE.to_string())
        }
    }
}

pub const UBW_DATA_DIR: &str = env!("CARGO_PKG_NAME");
pub const UBW_CONFIG_DIR: &str = env!("CARGO_PKG_NAME");
pub const UBW_APP_NAME: &str = env!("CARGO_PKG_NAME");
pub const UBW_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The file whose locks make prompts on the same terminal take turns.
pub fn prompt_lock_file() -> Result<PathBuf> {
    let data_dir = dirs::data_dir().context("Failed to determine data directory")?;
    Ok(data_dir.join(UBW_DATA_DIR).join("prompt.lock"))
}

/// Written by each logout, see [`crate::commands::agent::hand_over`].
pub fn last_logout_file() -> Result<PathBuf> {
    let data_dir = dirs::data_dir().context("Failed to determine data directory")?;
    Ok(data_dir.join(UBW_DATA_DIR).join("last-logout"))
}

/// The agent's pid file, which it holds locked for as long as it runs.
pub fn agent_pid_file() -> Result<PathBuf> {
    let data_dir = dirs::data_dir().context("Failed to determine data directory")?;
    Ok(data_dir.join(UBW_DATA_DIR).join("agent.pid"))
}
