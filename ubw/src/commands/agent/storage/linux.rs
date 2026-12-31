use std::time::Duration;

use anyhow::Result;
use log::{info, warn};
use zeroize::Zeroizing;

use crate::commands::agent::storage::{CredStorageTrait, keyring::KeyringStorage, memory::MemoryStorage};

/// Sealed with a key the kernel holds, or in plain memory where it can't.
pub enum LinuxStorage {
    Keyring(KeyringStorage),
    Memory(MemoryStorage),
}

impl CredStorageTrait for LinuxStorage {
    fn new() -> Result<Self> {
        match KeyringStorage::new() {
            Ok(storage) => {
                info!("secrets are encrypted with a key in the kernel's keyring");
                Ok(Self::Keyring(storage))
            }
            Err(e) => {
                warn!("No kernel keyring ({e:#}): secrets are kept in memory as they are, and can end up in swap");
                Ok(Self::Memory(MemoryStorage::new()?))
            }
        }
    }

    fn add(&mut self, name: &str, value: &str) -> Result<()> {
        match self {
            Self::Keyring(storage) => storage.add(name, value),
            Self::Memory(storage) => storage.add(name, value),
        }
    }

    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        match self {
            Self::Keyring(storage) => storage.get(name),
            Self::Memory(storage) => storage.get(name),
        }
    }

    fn names(&self) -> Vec<String> {
        match self {
            Self::Keyring(storage) => storage.names(),
            Self::Memory(storage) => storage.names(),
        }
    }

    fn remove(&mut self, name: &str) {
        match self {
            Self::Keyring(storage) => storage.remove(name),
            Self::Memory(storage) => storage.remove(name),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Keyring(storage) => storage.clear(),
            Self::Memory(storage) => storage.clear(),
        }
    }

    fn expire_in(&mut self, timeout: Duration) -> Result<()> {
        match self {
            Self::Keyring(storage) => storage.expire_in(timeout),
            Self::Memory(storage) => storage.expire_in(timeout),
        }
    }
}
