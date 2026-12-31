use std::{collections::HashSet, fs, io::ErrorKind, num::NonZeroU32, path::PathBuf, time::Duration};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::common::UBW_CONFIG_DIR;

const CONFIG_FILE_NAME: &str = "agent.json";

/// Which SSH signatures to ask about first.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmSsh {
    Never,
    /// Those a server asks for, over a connection with agent forwarding.
    #[default]
    Forwarded,
    Always,
}

/// The agent's settings, all of them optional. It reads them when it starts.
///
/// A mistake in there is an error, not something to carry on without: whoever
/// wrote it counts on it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Forget everything this long after the password was given.
    forget_after_minutes: Option<NonZeroU32>,
    /// Forget everything when the computer was suspended.
    pub forget_on_suspend: bool,
    pub confirm_ssh: ConfirmSsh,
    /// The SSH keys to always ask about, by their name or SHA256 fingerprint.
    pub confirm_ssh_keys: Vec<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            forget_after_minutes: None,
            forget_on_suspend: true,
            confirm_ssh: ConfirmSsh::default(),
            confirm_ssh_keys: Vec::new(),
        }
    }
}

impl AgentConfig {
    fn path() -> Result<PathBuf> {
        let config_dir = dirs::config_dir().context("Failed to determine config directory")?;

        Ok(config_dir.join(UBW_CONFIG_DIR).join(CONFIG_FILE_NAME))
    }

    pub fn load() -> Result<Self> {
        let path = Self::path()?;

        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
        };

        serde_json::from_str(&text).with_context(|| format!("Invalid agent settings in {}", path.display()))
    }

    /// Whether `confirm_ssh_keys` has a key, given the names of all the vault's
    /// items that have it. None is a name that can't be read, so it may well be.
    #[must_use]
    pub fn lists(&self, names: &[Option<String>], fingerprint: &str) -> bool {
        self.confirm_ssh_keys.iter().any(|entry| {
            entry == fingerprint || names.iter().any(|name| name.as_ref().is_none_or(|name| name == entry))
        })
    }

    /// The entries of `confirm_ssh_keys` that aren't the name or fingerprint of
    /// any of the vault's keys, so most likely mistakes.
    #[must_use]
    pub fn unknown_keys(&self, known: &HashSet<String>) -> Vec<String> {
        self.confirm_ssh_keys
            .iter()
            .filter(|entry| !known.contains(*entry))
            .map(|entry| {
                format!("confirm_ssh_keys has '{entry}', which is neither the name nor the SHA256 fingerprint of a key in the vault")
            })
            .collect()
    }

    #[must_use]
    pub fn forget_after(&self) -> Option<Duration> {
        self.forget_after_minutes
            .map(|minutes| Duration::from_secs(u64::from(minutes.get()).saturating_mul(60)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_left_out_have_their_default() -> Result<()> {
        assert_eq!(serde_json::from_str::<AgentConfig>("{}")?, AgentConfig::default());

        let config: AgentConfig = serde_json::from_str(r#"{"forget_after_minutes": 90, "confirm_ssh": "always"}"#)?;
        assert_eq!(config.forget_after(), Some(Duration::from_mins(90)));
        assert_eq!(config.confirm_ssh, ConfirmSsh::Always);
        assert!(config.forget_on_suspend);

        Ok(())
    }

    #[test]
    fn a_key_is_listed_by_any_of_its_names() -> Result<()> {
        let config: AgentConfig = serde_json::from_str(r#"{"confirm_ssh_keys": ["work", "SHA256:abc"]}"#)?;
        let named = |names: &[&str]| -> Vec<_> { names.iter().map(|name| Some((*name).to_string())).collect() };

        assert!(config.lists(&named(&["work"]), "SHA256:other"));
        assert!(config.lists(&named(&["work-old", "work"]), "SHA256:other"));
        assert!(config.lists(&named(&["home"]), "SHA256:abc"));
        assert!(!config.lists(&named(&["home", "Work"]), "SHA256:other"));

        // It could be the one, but not if none are listed
        assert!(config.lists(&[None], "SHA256:other"));
        assert!(!AgentConfig::default().lists(&[None], "SHA256:other"));

        Ok(())
    }

    #[test]
    fn entries_that_are_no_key_are_told() -> Result<()> {
        let config: AgentConfig = serde_json::from_str(r#"{"confirm_ssh_keys": ["work", "abc", "SHA256:abc"]}"#)?;
        let known = ["work", "SHA256:abc"].map(String::from).into();

        let unknown = config.unknown_keys(&known);
        assert_eq!(unknown.len(), 1);
        assert!(unknown.iter().all(|warning| warning.contains("'abc'")));

        Ok(())
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            r#"{"forget_after": 90}"#,
            r#"{"forget_after_minutes": 0}"#,
            r#"{"confirm_ssh": "sometimes"}"#,
            "",
        ] {
            assert!(serde_json::from_str::<AgentConfig>(text).is_err(), "{text}");
        }
    }
}
