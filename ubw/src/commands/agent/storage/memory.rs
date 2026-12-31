use std::{collections::HashMap, time::Duration};

use anyhow::Result;
use zeroize::Zeroizing;

use crate::commands::agent::storage::CredStorageTrait;

pub struct MemoryStorage {
    memory: HashMap<String, Zeroizing<String>>,
}

impl CredStorageTrait for MemoryStorage {
    fn new() -> Result<Self> {
        let memory = HashMap::new();

        Ok(Self { memory })
    }

    fn add(&mut self, name: &str, value: &str) -> Result<()> {
        self.memory.insert(name.to_string(), Zeroizing::new(value.to_string()));

        Ok(())
    }

    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        self.memory.get(name).cloned()
    }

    fn names(&self) -> Vec<String> {
        self.memory.keys().cloned().collect()
    }

    fn remove(&mut self, name: &str) {
        self.memory.remove(name);
    }

    fn clear(&mut self) {
        self.memory.clear();
    }

    /// The agent keeps the time itself, this is for storage that also can.
    fn expire_in(&mut self, _timeout: Duration) -> Result<()> {
        Ok(())
    }
}
