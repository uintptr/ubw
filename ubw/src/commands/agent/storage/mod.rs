use std::time::Duration;

use anyhow::Result;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod keyring;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod memory;

#[cfg(target_os = "linux")]
pub use linux::LinuxStorage as CredStorage;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::EnclaveStorage as CredStorage;

/// Where the agent's secrets are, by name.
pub trait CredStorageTrait {
    fn new() -> Result<Self>
    where
        Self: Sized;

    fn add(&mut self, name: &str, value: &str) -> Result<()>;

    fn get(&self, name: &str) -> Option<Zeroizing<String>>;

    /// What there is.
    fn names(&self) -> Vec<String>;

    fn remove(&mut self, name: &str);

    /// Forget everything.
    fn clear(&mut self);

    /// Have the system forget what's stored so far after `timeout`, if it can.
    fn expire_in(&mut self, timeout: Duration) -> Result<()>;
}

#[cfg(test)]
mod tests {

    use anyhow::Result;

    use crate::commands::agent::storage::{CredStorage, CredStorageTrait};

    #[test]
    fn stored_values_come_back_until_forgotten() -> Result<()> {
        let mut storage = CredStorage::new()?;
        let get = |storage: &CredStorage, name: &str| storage.get(name).map(|value| value.to_string());

        storage.add("hello", "world")?;
        storage.add("bye", "moon")?;
        assert_eq!(get(&storage, "hello").as_deref(), Some("world"));

        let mut names = storage.names();
        names.sort();
        assert_eq!(names, ["bye", "hello"]);

        storage.remove("hello");
        assert_eq!(get(&storage, "hello"), None);
        assert_eq!(get(&storage, "bye").as_deref(), Some("moon"));

        storage.clear();
        assert_eq!(get(&storage, "bye"), None);

        Ok(())
    }
}
