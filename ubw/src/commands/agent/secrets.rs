//! What the agent holds: a session, and the SSH keys used with it.
//!
//! It's all shared by the credentials and ssh-agent listeners, and forgotten
//! together: on logout, a while after logging in, or when the computer was
//! suspended, as the settings say.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use log::{error, info, warn};
use nix::time::{ClockId, clock_gettime};
use ssh_agent_lib::ssh_key::{LineEnding, PrivateKey};
use ubitwarden::{api::BwApi, credentials::BwAccount, error::Error, session::BwSessionData};
use zeroize::Zeroizing;

use crate::commands::agent::{
    config::AgentConfig,
    storage::{CredStorage, CredStorageTrait},
};

const SESSION: &str = "session";
const ACCOUNT: &str = "account";
/// Followed by the public key.
const SSH_KEY: &str = "ssh ";

/// How often to check whether it's time to forget. Any use checks too, so this
/// is for when there's none.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// Any less asleep is the two clocks being read one after the other.
const SUSPENDED: Duration = Duration::from_secs(1);

/// The time, on a clock that goes on while the computer is suspended, and how
/// much of it went by suspended.
#[derive(Clone, Copy)]
struct Clocks {
    now: Duration,
    asleep: Duration,
}

impl Clocks {
    #[cfg(target_os = "linux")]
    const WITH_SLEEP: ClockId = ClockId::CLOCK_BOOTTIME;
    #[cfg(target_os = "linux")]
    const WITHOUT_SLEEP: ClockId = ClockId::CLOCK_MONOTONIC;

    #[cfg(target_os = "macos")]
    const WITH_SLEEP: ClockId = ClockId::from_raw(libc::CLOCK_MONOTONIC_RAW);
    #[cfg(target_os = "macos")]
    const WITHOUT_SLEEP: ClockId = ClockId::from_raw(libc::CLOCK_UPTIME_RAW);

    fn read() -> Result<Self> {
        let now = Duration::from(clock_gettime(Self::WITH_SLEEP)?);
        let awake = Duration::from(clock_gettime(Self::WITHOUT_SLEEP)?);

        Ok(Self {
            now,
            asleep: now.saturating_sub(awake),
        })
    }
}

struct Inner {
    storage: CredStorage,
    /// Which login this is. Whatever was started in one, like renewing its
    /// session, must not end up in the next.
    login: u64,
    logged_in: bool,
    forget_after: Option<Duration>,
    forget_on_suspend: bool,
    /// When to forget, on [`Clocks::now`].
    forget_at: Option<Duration>,
    /// What [`Clocks::asleep`] was when last checked.
    asleep: Duration,
}

impl Inner {
    fn forget(&mut self) {
        self.storage.clear();
        self.login = self.login.wrapping_add(1);
        self.logged_in = false;
        self.forget_at = None;
    }

    fn forget_if_due(&mut self, clocks: Clocks) {
        let suspended = clocks.asleep > self.asleep.saturating_add(SUSPENDED);
        self.asleep = clocks.asleep;

        if !self.logged_in {
            return;
        }

        if suspended && self.forget_on_suspend {
            info!("the computer was suspended: logging out");
            self.forget();
        } else if self.forget_at.is_some_and(|at| clocks.now >= at) {
            info!("logged in for as long as the settings allow: logging out");
            self.forget();
        }
    }

    fn log_in(&mut self, session: &BwSessionData, clocks: Clocks) -> Result<()> {
        self.forget();

        let left = match self.forget_after {
            Some(after) => {
                // A session can come from the agent we replace
                let left = after.saturating_sub(session.age()?);

                if left.is_zero() {
                    info!("the session is older than the settings allow, not taking it");
                    return Ok(());
                }

                Some(left)
            }
            None => None,
        };

        // On its own, so telling whose session it is doesn't involve the session
        let account = serde_json::to_string(&BwAccount {
            email: session.email.clone(),
            server_url: session.server_url.clone(),
        })?;

        self.store_session(session)?;
        self.storage.add(ACCOUNT, &account)?;
        self.logged_in = true;

        if let Some(left) = left {
            self.forget_at = Some(clocks.now.saturating_add(left));

            // We forget in time ourselves: this is for good measure
            if let Err(e) = self.storage.expire_in(left) {
                warn!("{e:#}");
            }
        }

        Ok(())
    }

    fn store_session(&mut self, session: &BwSessionData) -> Result<()> {
        let session = Zeroizing::new(serde_json::to_string(session)?);

        self.storage.add(SESSION, &session)
    }

    fn session(&self) -> Result<Option<BwSessionData>> {
        match self.storage.get(SESSION) {
            Some(session) => Ok(Some(serde_json::from_str(&session)?)),
            None => Ok(None),
        }
    }
}

/// An SSH key, with the name of every item in the vault that has it. None is a
/// name that can't be read.
#[derive(Clone, Debug, PartialEq)]
pub struct SshKey {
    pub names: Vec<Option<String>>,
    pub private_key: PrivateKey,
}

impl SshKey {
    /// The names on a line of their own, then the key.
    fn encode(&self) -> Result<Zeroizing<String>> {
        let names = serde_json::to_string(&self.names)?;
        let key = self
            .private_key
            .to_openssh(LineEnding::LF)
            .context("Failed to encode an SSH key")?;

        Ok(Zeroizing::new([names.as_str(), key.as_str()].join("\n")))
    }

    fn split(encoded: &str) -> Result<(Vec<Option<String>>, &str)> {
        let (names, key) = encoded.split_once('\n').context("Failed to read back an SSH key")?;

        Ok((serde_json::from_str(names)?, key))
    }

    fn decode(encoded: &str) -> Result<Self> {
        let (names, key) = Self::split(encoded)?;

        Ok(Self {
            names,
            private_key: PrivateKey::from_openssh(key).context("Failed to read back an SSH key")?,
        })
    }
}

/// The last time renewing the session failed.
struct FailedRenewal {
    at: Instant,
    login: u64,
    error: String,
}

#[derive(Clone)]
pub struct Secrets {
    inner: Arc<Mutex<Inner>>,
    /// Held while renewing the session, so it's done once for everyone waiting,
    /// whether it works or not.
    renewing: Arc<Mutex<Option<FailedRenewal>>>,
}

impl Secrets {
    pub fn new(config: &AgentConfig) -> Result<Self> {
        let storage = CredStorage::new().context("Failed to initialize credential storage")?;

        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                storage,
                login: 0,
                logged_in: false,
                forget_after: config.forget_after(),
                forget_on_suspend: config.forget_on_suspend,
                forget_at: None,
                asleep: Clocks::read()?.asleep,
            })),
            renewing: Arc::default(),
        })
    }

    /// What's left after forgetting what has to be. Every use goes through here,
    /// so nothing is available even a moment too long.
    fn lock(&self) -> Result<MutexGuard<'_, Inner>> {
        let mut inner = self.inner.lock().map_err(|_| anyhow!("the secrets' lock was poisoned"))?;
        inner.forget_if_due(Clocks::read()?);

        Ok(inner)
    }

    /// Forget in time even if nobody asks for anything, on a thread of its own.
    pub fn spawn_timer(&self) -> Result<()> {
        let secrets = self.clone();

        thread::Builder::new()
            .name("forget-timer".into())
            .spawn(move || {
                loop {
                    thread::sleep(CHECK_EVERY);

                    if let Err(e) = secrets.lock() {
                        error!("Unable to check whether to log out ({e:#})");
                    }
                }
            })
            .context("Failed to spawn the forget timer thread")?;

        Ok(())
    }

    pub fn log_in(&self, session: &BwSessionData) -> Result<()> {
        self.lock()?.log_in(session, Clocks::read()?)
    }

    pub fn forget(&self) -> Result<()> {
        self.lock()?.forget();

        Ok(())
    }

    /// Forget, unless someone logged in again since `login`.
    fn forget_login(&self, login: u64) -> Result<()> {
        let mut inner = self.lock()?;

        if inner.login == login {
            inner.forget();
        }

        Ok(())
    }

    /// Which login this is, for [`Self::add_ssh_key`].
    pub fn login(&self) -> Result<u64> {
        Ok(self.lock()?.login)
    }

    pub fn account(&self) -> Result<Option<BwAccount>> {
        let account = self.lock()?.storage.get(ACCOUNT);

        account.map(|account| Ok(serde_json::from_str(&account)?)).transpose()
    }

    /// The session as it is, expired or not, to hand over to a newer agent.
    pub fn session_as_is(&self) -> Result<Option<BwSessionData>> {
        self.lock()?.session()
    }

    /// The session if it hasn't expired, or else how to renew it.
    fn session_and_login(&self) -> Result<Option<(BwSessionData, u64)>> {
        let inner = self.lock()?;

        Ok(inner.session()?.map(|session| (session, inner.login)))
    }

    /// The session, renewed if it expired. None if nobody is logged in, or if
    /// the server doesn't let us renew it, as after a password change.
    pub fn session(&self) -> Result<Option<BwSessionData>> {
        match self.session_and_login()? {
            Some((session, _)) if session.expired()? => {}
            other => return Ok(other.map(|(session, _)| session)),
        }

        let asked = Instant::now();
        let mut last_failure = self.renewing.lock().map_err(|_| anyhow!("the renewal lock was poisoned"))?;

        // Someone else may have renewed it while we waited
        let (session, login) = match self.session_and_login()? {
            Some((session, login)) if session.expired()? => (session, login),
            other => return Ok(other.map(|(session, _)| session)),
        };

        // Or tried to. A server that doesn't answer takes a while to fail, which
        // everyone waiting would do in turn.
        if let Some(failure) = last_failure
            .as_ref()
            .filter(|failure| failure.login == login && failure.at >= asked)
        {
            bail!("{}", failure.error);
        }

        // Without the lock: this can take as long as the server likes
        let renewed = BwApi::new(&session.email, &session.server_url)?.refresh(&session.auth);

        match renewed {
            Ok(auth) => {
                let session = session.renewed(auth)?;
                let mut inner = self.lock()?;

                if inner.login != login {
                    info!("logged out while renewing the session");
                    return Ok(None);
                }

                inner.store_session(&session)?;

                Ok(Some(session))
            }
            Err(Error::AuthRefused(message)) => {
                warn!("the server no longer accepts the session ({message}): logging out");
                self.forget_login(login)?;

                Ok(None)
            }
            Err(e) => {
                let e = anyhow!(e).context("Failed to renew the session");

                *last_failure = Some(FailedRenewal {
                    at: Instant::now(),
                    login,
                    error: format!("{e:#}"),
                });

                Err(e)
            }
        }
    }

    //
    // SSH keys
    //
    pub fn ssh_key(&self, public_key: &str) -> Result<Option<SshKey>> {
        let key = self.lock()?.storage.get(&format!("{SSH_KEY}{public_key}"));

        key.map(|key| SshKey::decode(&key)).transpose()
    }

    /// Keep an SSH key for the next time, if `login` is still the current one.
    pub fn add_ssh_key(&self, login: u64, public_key: &str, key: &SshKey) -> Result<()> {
        let key = key.encode()?;
        let mut inner = self.lock()?;

        if inner.login != login {
            info!("logged out while getting {public_key}, not keeping it");
            return Ok(());
        }

        inner.storage.add(&format!("{SSH_KEY}{public_key}"), &key)
    }

    /// Forget the SSH keys that `keep` says no to, given their public key and
    /// names.
    pub fn retain_ssh_keys(&self, keep: impl Fn(&str, &[Option<String>]) -> bool) -> Result<()> {
        let mut inner = self.lock()?;

        for entry in inner.storage.names() {
            let Some(public_key) = entry.strip_prefix(SSH_KEY) else {
                continue;
            };

            let kept = inner
                .storage
                .get(&entry)
                .is_some_and(|key| SshKey::split(&key).is_ok_and(|(names, _)| keep(public_key, &names)));

            if !kept {
                inner.storage.remove(&entry);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use std::{
        net::TcpListener,
        sync::atomic::{AtomicU32, Ordering},
    };

    use rsa::rand_core::OsRng;
    use ssh_agent_lib::ssh_key::Algorithm;

    use super::*;

    pub fn secrets() -> Result<Secrets> {
        Secrets::new(&AgentConfig::default())
    }

    /// A session given `age` seconds ago, that has yet to expire.
    pub fn session(age: u64) -> Result<BwSessionData> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();

        Ok(serde_json::from_value(serde_json::json!({
            "expiry_ts": now.saturating_add(3600),
            "login_ts": now.saturating_sub(age),
            "email": "joe@example.com",
            "server_url": "https://bw.example.com",
            "auth": {
                "KdfIterations": 600_000,
                "Key": "2.key",
                "access_token": "access",
                "refresh_token": "refresh",
                "expires_in": 7200,
                "token_type": "Bearer",
                "scope": "api offline_access",
            },
            "key": "a2V5",
        }))?)
    }

    fn clocks(now: u64, asleep: u64) -> Clocks {
        Clocks {
            now: Duration::from_secs(now),
            asleep: Duration::from_secs(asleep),
        }
    }

    fn inner(config: &str) -> Result<Inner> {
        let config: AgentConfig = serde_json::from_str(config)?;

        Ok(Inner {
            storage: CredStorage::new()?,
            login: 0,
            logged_in: false,
            forget_after: config.forget_after(),
            forget_on_suspend: config.forget_on_suspend,
            forget_at: None,
            asleep: Duration::ZERO,
        })
    }

    #[test]
    fn suspending_logs_out() -> Result<()> {
        let mut inner = inner("{}")?;
        inner.log_in(&session(0)?, clocks(100, 0))?;

        inner.forget_if_due(clocks(100_000, 0));
        assert!(inner.session()?.is_some());

        inner.forget_if_due(clocks(100_010, 5));
        assert!(inner.session()?.is_none());

        // Only once: that same sleep doesn't count against the next login
        inner.log_in(&session(0)?, clocks(100_020, 5))?;
        inner.forget_if_due(clocks(100_030, 5));
        assert!(inner.session()?.is_some());

        Ok(())
    }

    #[test]
    fn suspending_can_be_allowed() -> Result<()> {
        let mut inner = inner(r#"{"forget_on_suspend": false}"#)?;
        inner.log_in(&session(0)?, clocks(100, 0))?;

        inner.forget_if_due(clocks(100_000, 50_000));
        assert!(inner.session()?.is_some());

        Ok(())
    }

    #[test]
    fn logins_last_as_long_as_the_settings_say() -> Result<()> {
        let mut inner = inner(r#"{"forget_after_minutes": 10}"#)?;
        inner.log_in(&session(0)?, clocks(1000, 0))?;

        inner.forget_if_due(clocks(1590, 0));
        assert!(inner.session()?.is_some());
        inner.forget_if_due(clocks(1601, 0));
        assert!(inner.session()?.is_none());

        // Replacing the agent doesn't start the time over
        inner.log_in(&session(500)?, clocks(2000, 0))?;
        inner.forget_if_due(clocks(2101, 0));
        assert!(inner.session()?.is_none());

        inner.log_in(&session(601)?, clocks(3000, 0))?;
        assert!(inner.session()?.is_none());

        Ok(())
    }

    #[test]
    fn a_renewal_that_fails_fails_for_everyone_waiting() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", server.local_addr()?);
        let attempts = Arc::new(AtomicU32::new(0));

        // One that takes its time, and never answers
        let counted = Arc::clone(&attempts);
        thread::spawn(move || {
            for client in server.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(700));
                drop(client);
            }
        });

        let mut expired = serde_json::to_value(session(0)?)?;
        if let Some(fields) = expired.as_object_mut() {
            fields.insert("expiry_ts".into(), 0.into());
            fields.insert("server_url".into(), url.into());
        }

        let secrets = secrets()?;
        secrets.log_in(&serde_json::from_value(expired)?)?;

        let waiting: Vec<_> = (0..6)
            .map(|_| {
                let secrets = secrets.clone();
                thread::spawn(move || secrets.session().is_err())
            })
            .collect();

        for waiting in waiting {
            assert!(waiting.join().is_ok_and(|failed| failed));
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // It's not the last word on it, nor a reason to log out
        assert!(secrets.session().is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(secrets.account()?.is_some());

        Ok(())
    }

    #[test]
    fn logging_out_forgets_the_ssh_keys_too() -> Result<()> {
        let secrets = secrets()?;
        let key = SshKey {
            names: vec![Some("one\ntwo".into()), None],
            private_key: PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?,
        };

        secrets.log_in(&session(0)?)?;
        let login = secrets.login()?;
        secrets.add_ssh_key(login, "a key", &key)?;
        assert_eq!(secrets.ssh_key("a key")?, Some(key.clone()));

        secrets.forget()?;
        assert!(secrets.account()?.is_none());
        assert!(secrets.session()?.is_none());
        assert!(secrets.ssh_key("a key")?.is_none());

        // One that was on its way when logging out isn't kept either
        secrets.add_ssh_key(login, "a key", &key)?;
        assert!(secrets.ssh_key("a key")?.is_none());

        Ok(())
    }
}
