use anyhow::{Result, bail};
use log::error;
use security_framework::key::{GenerateKeyOptions, KeyType, SecKey};
use std::{collections::HashMap, time::Duration};
use zeroize::Zeroizing;

use crate::commands::agent::storage::CredStorageTrait;

pub struct EnclaveStorage {
    key: SecKey,
    memory: HashMap<String, Vec<u8>>,
}

impl CredStorageTrait for EnclaveStorage {
    fn new() -> Result<Self> {
        let memory = HashMap::new();

        let mut opt = GenerateKeyOptions::default();

        opt.set_token(security_framework::key::Token::SecureEnclave);
        opt.set_key_type(KeyType::ec());
        opt.set_size_in_bits(256);

        let key = match SecKey::new(&opt) {
            Ok(v) => v,
            Err(e) => {
                error!("Unable to create enclave key ({e})");
                bail!("Unable to create enclave key");
            }
        };

        Ok(Self { key, memory })
    }

    fn add(&mut self, name: &str, value: &str) -> Result<()> {
        if let Some(public_key) = self.key.public_key() {
            let ret = public_key.encrypt_data(
                security_framework::key::Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                value.as_bytes(),
            );

            let ciphertext = match ret {
                Ok(v) => v,
                Err(e) => {
                    error!("Unable to encrypt value ({e})");
                    bail!("Unable to encrypt value");
                }
            };

            self.memory.insert(name.to_string(), ciphertext);
        } else {
            bail!("public key not found");
        }

        Ok(())
    }

    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        let cipher_text = self.memory.get(name)?;

        let ret = self.key.decrypt_data(
            security_framework::key::Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            cipher_text,
        );

        let plain = match ret {
            Ok(v) => v,
            Err(e) => {
                error!("Unable to decrypt key for {name} ({e})");
                return None;
            }
        };

        String::from_utf8(plain).ok().map(Zeroizing::new)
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

    /// The enclave has no such thing: the agent keeps the time itself.
    fn expire_in(&mut self, _timeout: Duration) -> Result<()> {
        Ok(())
    }
}
