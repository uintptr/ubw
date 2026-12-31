//! Values sealed with a key that the kernel holds.
//!
//! The key is in the process keyring, which only this process can read: not
//! the user's others, nor a program it runs. The kernel never swaps it out,
//! forgets it once its timeout passes, and drops it with the process.

use std::{
    collections::HashMap,
    ffi::CString,
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use libc::{c_long, c_ulong};
use log::{error, warn};
use orion::aead::{self, SecretKey};
use zeroize::Zeroizing;

use crate::commands::agent::storage::CredStorageTrait;

const KEY_SIZE: usize = 32;

fn check(ret: c_long) -> io::Result<c_long> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// A sealing key, held by the kernel. Dropping it destroys it.
struct KernelKey {
    serial: c_long,
}

impl KernelKey {
    fn generate() -> Result<Self> {
        // Adding a key under a name that's taken would replace that one.
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let name = CString::new(format!("ubw-agent:{}", COUNT.fetch_add(1, Ordering::Relaxed)))?;

        let key = SecretKey::generate()?;
        let bytes = key.unprotected_as_ref();

        // SAFETY: both strings are NUL terminated, `bytes` is live for the
        // call, and the length is its own.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                c"user".as_ptr(),
                name.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
                c_long::from(libc::KEY_SPEC_PROCESS_KEYRING),
            )
        };

        let serial = check(ret).context("Failed to add a key to the process keyring")?;

        Ok(Self { serial })
    }

    fn read(&self) -> Result<SecretKey> {
        let mut bytes = Zeroizing::new([0u8; KEY_SIZE]);

        // SAFETY: the kernel writes at most the length we give, which is what
        // `bytes` has.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                c_ulong::from(libc::KEYCTL_READ),
                self.serial,
                bytes.as_mut_ptr(),
                bytes.len(),
            )
        };

        let len = check(ret).context("Failed to read the key from the process keyring")?;

        if usize::try_from(len)? != KEY_SIZE {
            bail!("the key in the process keyring is {len} bytes");
        }

        SecretKey::try_from(&*bytes).context("The key in the process keyring isn't valid")
    }

    fn expire_in(&self, timeout: Duration) -> Result<()> {
        // Zero would mean never.
        let seconds = c_ulong::try_from(timeout.as_secs().max(1))?;

        // SAFETY: KEYCTL_SET_TIMEOUT takes integers only, no memory of ours.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                c_ulong::from(libc::KEYCTL_SET_TIMEOUT),
                self.serial,
                seconds,
            )
        };

        check(ret).context("Failed to set the timeout of the key")?;

        Ok(())
    }
}

impl Drop for KernelKey {
    fn drop(&mut self) {
        // SAFETY: KEYCTL_INVALIDATE takes integers only, no memory of ours.
        let ret = unsafe { libc::syscall(libc::SYS_keyctl, c_ulong::from(libc::KEYCTL_INVALIDATE), self.serial) };

        if let Err(e) = check(ret) {
            // One that expired is as good as gone.
            warn!("Unable to destroy the key in the process keyring ({e})");
        }
    }
}

pub struct KeyringStorage {
    /// None until there's something to seal.
    key: Option<KernelKey>,
    sealed: HashMap<String, Vec<u8>>,
}

impl CredStorageTrait for KeyringStorage {
    /// Fails where keyrings aren't available, such as in most containers.
    ///
    /// Has to run before the threads that use the storage start: a thread gets
    /// the process keyring from the one that starts it, and one that has none
    /// yet would make its own.
    fn new() -> Result<Self> {
        KernelKey::generate()?.read()?;

        Ok(Self {
            key: None,
            sealed: HashMap::new(),
        })
    }

    fn add(&mut self, name: &str, value: &str) -> Result<()> {
        let key = match &self.key {
            Some(key) => key,
            None => self.key.insert(KernelKey::generate()?),
        };

        let sealed = aead::seal(&key.read()?, value.as_bytes()).context("Unable to encrypt value")?;

        self.sealed.insert(name.to_string(), sealed);

        Ok(())
    }

    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        let sealed = self.sealed.get(name)?;

        let key = match self.key.as_ref()?.read() {
            Ok(key) => key,
            Err(e) => {
                error!("Unable to decrypt {name} ({e:#})");
                return None;
            }
        };

        let Ok(plain) = aead::open(&key, sealed) else {
            error!("Unable to decrypt {name}");
            return None;
        };

        String::from_utf8(plain).ok().map(Zeroizing::new)
    }

    fn names(&self) -> Vec<String> {
        self.sealed.keys().cloned().collect()
    }

    fn remove(&mut self, name: &str) {
        self.sealed.remove(name);
    }

    fn clear(&mut self) {
        self.key = None;
        self.sealed.clear();
    }

    fn expire_in(&mut self, timeout: Duration) -> Result<()> {
        match &self.key {
            Some(key) => key.expire_in(timeout),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    /// None where the tests run without keyrings.
    fn storage() -> Option<KeyringStorage> {
        KeyringStorage::new().ok()
    }

    #[test]
    fn values_are_sealed_and_readable_from_later_threads() -> Result<()> {
        let Some(mut storage) = storage() else { return Ok(()) };

        storage.add("session", "a secret value")?;

        let sealed = storage.sealed.get("session").context("not stored")?;
        assert!(!sealed.windows(6).any(|window| window == b"secret"));

        let read = thread::spawn(move || storage.get("session")).join();
        assert_eq!(
            read.ok().flatten().as_deref().map(String::as_str),
            Some("a secret value")
        );

        Ok(())
    }

    #[test]
    fn clearing_destroys_the_key() -> Result<()> {
        let Some(mut storage) = storage() else { return Ok(()) };

        storage.add("session", "a secret value")?;
        let serial = storage.key.as_ref().context("no key")?.serial;

        storage.clear();
        assert!(storage.get("session").is_none());

        // Not dropped, that's been done
        let destroyed = std::mem::ManuallyDrop::new(KernelKey { serial });
        assert!(destroyed.read().is_err());

        // And it's good for another login
        storage.add("session", "another one")?;
        assert_eq!(
            storage.get("session").as_deref().map(String::as_str),
            Some("another one")
        );

        Ok(())
    }

    #[test]
    fn values_are_gone_after_the_timeout() -> Result<()> {
        let Some(mut storage) = storage() else { return Ok(()) };

        storage.add("session", "a secret value")?;
        storage.expire_in(Duration::from_secs(1))?;
        assert!(storage.get("session").is_some());

        thread::sleep(Duration::from_millis(2100));
        assert!(storage.get("session").is_none());

        Ok(())
    }
}
