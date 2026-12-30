//! Connecting to the agent, and replacing it when it's older than us.
//!
//! The agent keeps running across upgrades: installing a new `ubw` replaces
//! the file, not the process. So the first time a `ubw` command talks to the
//! agent, it asks the agent's version. If the agent is older, or too old to
//! know the request, the command hands the credentials and session over to a
//! fresh agent started from its own binary, then carries on with that one. No
//! password is asked for, and the user never has to restart anything.

use std::{
    fs::{File, TryLockError},
    io::ErrorKind,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use log::{info, warn};
use ubitwarden_agent::agent::UBWAgent;

use crate::{
    commands::agent::server::spawn_server,
    common::{UBW_APP_VERSION, agent_pid_file},
};

/// Set once this process has checked the agent's version, so the commands
/// that connect more than once only ask the first time.
static CHECKED: AtomicBool = AtomicBool::new(false);

/// How long to wait for a stopped agent to let go of its sockets and pid file.
const STOP_WAIT: Duration = Duration::from_secs(2);
const STOP_POLL: Duration = Duration::from_millis(50);

/// Connect to the running agent, replacing it first if it's older than us.
pub fn connect() -> Result<UBWAgent> {
    let agent = UBWAgent::client()?;

    if CHECKED.swap(true, Ordering::SeqCst) {
        return Ok(agent);
    }

    up_to_date(agent)
}

/// Like [`connect`], starting an agent if none is running.
pub fn connect_or_spawn() -> Result<UBWAgent> {
    if let Ok(agent) = connect() {
        return Ok(agent);
    }

    info!("unable to talk to the server. spawning a new one");

    // One we start ourselves is from our own binary: nothing to check.
    CHECKED.store(true, Ordering::SeqCst);

    spawn_server().context("Failed to spawn credential cache server")
}

/// The agent, or a fresh one from our binary if `agent` is older.
fn up_to_date(mut agent: UBWAgent) -> Result<UBWAgent> {
    match agent.version() {
        Ok(version) if !is_older(&version, UBW_APP_VERSION) => return Ok(agent),
        Ok(version) => info!("the agent is version {version}, older than {UBW_APP_VERSION}: replacing it"),
        // Agents from before the request drop the connection on it.
        Err(e) => info!("the agent doesn't tell its version ({e}): replacing it with {UBW_APP_VERSION}"),
    }

    drop(agent);

    match replace() {
        Ok(agent) => Ok(agent),
        Err(e) => {
            // Still better than failing: the old one may be running yet.
            warn!("Failed to replace the agent ({e:#})");
            Ok(UBWAgent::client()?)
        }
    }
}

/// Hand the old agent's credentials and session to a fresh one, started
/// from our own binary, and return a connection to it.
fn replace() -> Result<UBWAgent> {
    // A new connection: an old agent dropped the one that asked its version.
    let mut old = UBWAgent::client().context("Failed to reconnect to the agent")?;

    // Either may be missing, if nobody logged in yet.
    let credentials = old.credentials_fetch().ok();
    let session = old.session_fetch().ok();

    old.quit().context("Failed to stop the agent")?;
    drop(old);

    // The new agent can only bind the sockets once the old one let go.
    wait_until_stopped()?;

    let mut new = spawn_server().context("Failed to start the new agent")?;

    if let Some(credentials) = &credentials {
        new.credentials_store(
            credentials.email.as_str(),
            credentials.server_url.as_str(),
            credentials.password.as_str(),
        )
        .context("Failed to hand the credentials to the new agent")?;
    }

    if let Some(session) = &session {
        new.session_store(session)
            .context("Failed to hand the session to the new agent")?;
    }

    info!("replaced the agent with version {UBW_APP_VERSION}");

    Ok(new)
}

/// Wait for the old agent's process to end. Its socket going quiet isn't
/// enough: on macOS that's a file it removes on the way out, and the new
/// agent can't start until the old one's lock on the pid file is gone.
fn wait_until_stopped() -> Result<()> {
    let pid_file = agent_pid_file()?;

    for _ in 0..STOP_WAIT.as_millis().div_ceil(STOP_POLL.as_millis()) {
        if UBWAgent::client().is_err() && !is_locked(&pid_file)? {
            return Ok(());
        }
        thread::sleep(STOP_POLL);
    }

    bail!("the old agent is still running after {STOP_WAIT:?}")
}

/// Whether a running agent holds the pid file. Our own lock, if we get it,
/// goes as the file closes, before the new agent needs it.
fn is_locked(pid_file: &std::path::Path) -> Result<bool> {
    let file = match File::open(pid_file) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("Failed to open {}", pid_file.display())),
    };

    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("Failed to lock {}", pid_file.display())),
    }
}

/// Whether version `theirs` comes before `ours`. Versions are `MAJOR.MINOR.PATCH`;
/// anything else isn't older, so a version we can't read never causes a restart.
pub(in crate::commands) fn is_older(theirs: &str, ours: &str) -> bool {
    fn parse(version: &str) -> Option<[u64; 3]> {
        let mut parts = version.trim().split('.').map(|part| part.parse().ok());
        let parsed = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(parsed)
    }

    match (parse(theirs), parse(ours)) {
        (Some(theirs), Some(ours)) => theirs < ours,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_older;

    #[test]
    fn only_strictly_older_versions_are_older() {
        assert!(is_older("0.6.0", "0.6.1"));
        assert!(is_older("0.6.0", "0.7.0"));
        assert!(is_older("0.6.9", "0.7.0"));
        assert!(is_older("0.9.0", "0.10.0"));
        assert!(is_older("1.2.3", "1.2.4"));

        assert!(!is_older("0.7.0", "0.7.0"));
        assert!(!is_older("0.8.0", "0.7.0"));
        assert!(!is_older("0.10.0", "0.9.0"));
    }

    #[test]
    fn versions_we_cant_read_are_not_older() {
        assert!(!is_older("", "0.7.0"));
        assert!(!is_older("0.7", "0.8.0"));
        assert!(!is_older("0.7.0-beta", "0.8.0"));
        assert!(!is_older("0.7.0.1", "0.8.0"));
        assert!(!is_older("0.6.0", "garbage"));
    }
}
