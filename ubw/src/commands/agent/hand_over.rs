//! What an agent hands over to the one that takes its place.
//!
//! From when the session is copied until the new agent answers, a logout only
//! reaches the old one, if any, and not the copy. So `ubw logout` first leaves a
//! mark, and the new agent looks for it once its sockets are there: it either
//! sees the mark, or the logout that made it later finds the new agent.

use std::{
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use log::{error, info};
use serde::{Deserialize, Serialize};
use ubitwarden::session::BwSessionData;
use zeroize::Zeroizing;

use crate::common::last_logout_file;

/// Tells one logout from another. Empty if there never was one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct LastLogout(String);

impl LastLogout {
    fn read(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(mark) => Ok(Self(mark)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self(String::new())),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
        }
    }

    fn mark(path: &Path) -> Result<()> {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let mark = format!("{}-{}", since_epoch.as_nanos(), process::id());

        // Moved in place, so it's never seen half written
        let tmp = path.with_extension(process::id().to_string());

        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
        }

        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut file| file.write_all(mark.as_bytes()))
            .and_then(|()| fs::rename(&tmp, path))
            .with_context(|| format!("Failed to write {}", path.display()))
    }
}

/// Have an agent that is about to take over forget the session it was handed.
pub fn mark_logout() -> Result<()> {
    LastLogout::mark(&last_logout_file()?)
}

/// Goes through a pipe as JSON. It's an older agent that writes it, so any later
/// version has to understand what this one does.
#[derive(Deserialize, Serialize)]
pub struct HandOver {
    last_logout: LastLogout,
    session: Option<BwSessionData>,
}

impl HandOver {
    /// `session` gets the one to hand over. It's called at the right time: a
    /// logout from then on counts.
    pub fn new(session: impl FnOnce() -> Result<Option<BwSessionData>>) -> Result<Self> {
        Self::with_mark(&last_logout_file()?, session)
    }

    fn with_mark(path: &Path, session: impl FnOnce() -> Result<Option<BwSessionData>>) -> Result<Self> {
        Ok(Self {
            last_logout: LastLogout::read(path)?,
            session: session()?,
        })
    }

    #[must_use]
    pub fn session(&self) -> Option<&BwSessionData> {
        self.session.as_ref()
    }

    pub fn write(&self, stream: &mut impl Write) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_string(self)?);

        stream.write_all(json.as_bytes()).context("Failed to hand over the session")
    }

    /// What was handed over to us, on our standard input.
    pub fn from_stdin() -> Result<Self> {
        // Sized up front, so it doesn't grow and leave copies behind
        let mut json = Zeroizing::new(String::with_capacity(16 * 1024));

        io::stdin()
            .read_to_string(&mut json)
            .context("Failed to read the session handed over")?;

        serde_json::from_str(&json).context("Failed to understand the session handed over")
    }

    /// The session, unless there was a logout since it was copied. To be called
    /// once a logout would find us.
    #[must_use]
    pub fn into_session(self) -> Option<BwSessionData> {
        match last_logout_file() {
            Ok(path) => self.session_if_unmarked(&path),
            Err(e) => {
                error!("{e:#}, not taking the session");
                None
            }
        }
    }

    fn session_if_unmarked(self, path: &Path) -> Option<BwSessionData> {
        match LastLogout::read(path) {
            Ok(last_logout) if last_logout == self.last_logout => self.session,
            Ok(_) => {
                info!("there was a logout during the hand-over, not taking the session");
                None
            }
            Err(e) => {
                error!("{e:#}, not taking the session");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::agent::{secrets::tests::session, upgrade::tests::Scratch};

    #[test]
    fn a_logout_during_the_hand_over_counts() -> Result<()> {
        let scratch = Scratch::new("last-logout")?;
        let mark = scratch.path("new-dir/last-logout");
        let hand_over = || HandOver::with_mark(&mark, || Ok(Some(session(0)?)));

        // Never logged out
        assert!(hand_over()?.session_if_unmarked(&mark).is_some());

        // Logged out before
        LastLogout::mark(&mark)?;
        assert!(hand_over()?.session_if_unmarked(&mark).is_some());

        // Logged out since
        let copied = hand_over()?;
        LastLogout::mark(&mark)?;
        assert!(copied.session_if_unmarked(&mark).is_none());

        // Or while it was being copied
        let copied = HandOver::with_mark(&mark, || {
            LastLogout::mark(&mark)?;
            Ok(Some(session(0)?))
        })?;
        assert!(copied.session_if_unmarked(&mark).is_none());

        Ok(())
    }

    #[test]
    fn what_is_written_is_what_is_read() -> Result<()> {
        let scratch = Scratch::new("hand-over-json")?;
        let mut json = Vec::new();

        HandOver::with_mark(&scratch.path("none"), || Ok(Some(session(0)?)))?.write(&mut json)?;

        let read: HandOver = serde_json::from_slice(&json)?;
        let session = read.session().context("no session")?;
        assert_eq!(session.auth.refresh_token.as_deref(), Some("refresh"));

        Ok(())
    }
}
