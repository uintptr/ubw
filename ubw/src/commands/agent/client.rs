//! Connecting to the agent, and replacing it when it's older than us.
//!
//! The agent keeps running across upgrades: installing a new `ubw` replaces
//! the file, not the process. It notices, and hands its session over to the new
//! one, see [`super::upgrade`]. But agents from before 0.9.0 leave that to the
//! first `ubw` command that talks to them, as does one whose file isn't the one
//! that was replaced. So a command asks the agent's version when it connects,
//! and starts a new agent if it's older, with the session it has. The user never
//! has to restart anything.

use std::{
    env,
    fs::{File, TryLockError},
    io::ErrorKind,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use log::{info, warn};
use ubitwarden::session::BwSession;
use ubitwarden_agent::agent::UBWAgent;

use crate::{
    commands::agent::{
        config::AgentConfig,
        hand_over::HandOver,
        server::{SPAWN_WAIT, spawn_server},
        upgrade::{self, HAND_OVER_WAIT},
    },
    common::{UBW_APP_VERSION, agent_pid_file},
};

/// Set once this process has checked the agent's version, so the commands
/// that connect more than once only ask the first time.
static CHECKED: AtomicBool = AtomicBool::new(false);

/// Agents hand their session over to a new one by themselves since this version.
const HANDS_OVER: &str = "0.9.0";

/// How long to leave it to them. They look for a new binary every 2 seconds,
/// and want it to stay the same for another.
const HANDS_OVER_WAIT: Duration = Duration::from_secs(6);

/// How long to wait for a stopped agent to let go of its sockets and pid file.
const STOP_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(50);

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
    let version = match agent.version() {
        Ok(version) if !is_older(&version, UBW_APP_VERSION) => return Ok(agent),
        Ok(version) => {
            info!("the agent is version {version}, older than {UBW_APP_VERSION}: replacing it");
            Some(version)
        }
        // Agents from before the request drop the connection on it.
        Err(e) => {
            info!("the agent doesn't tell its version ({e}): replacing it with {UBW_APP_VERSION}");
            None
        }
    };

    drop(agent);

    // It's better at it: we don't get what it takes to renew the session.
    if version.is_some_and(|version| !is_older(&version, HANDS_OVER))
        && let Some(agent) = wait_until_replaced(HANDS_OVER_WAIT)
    {
        return Ok(agent);
    }

    match replace() {
        Ok(agent) => Ok(agent),
        Err(e) => {
            // Still better than failing: the old one may be running yet.
            warn!("Failed to replace the agent ({e:#})");
            Ok(UBWAgent::client()?)
        }
    }
}

/// Wait for an agent that isn't older than us.
fn wait_until_replaced(deadline: Duration) -> Option<UBWAgent> {
    for _ in 0..deadline.as_millis().div_ceil(POLL.as_millis()) {
        if let Ok(mut agent) = UBWAgent::client()
            && let Ok(version) = agent.version()
            && !is_older(&version, UBW_APP_VERSION)
        {
            return Some(agent);
        }
        thread::sleep(POLL);
    }

    None
}

/// The session of an older agent, if somebody logged in to it.
fn older_session() -> Result<Option<BwSession>> {
    // A new connection: an old agent dropped the one that asked its version.
    let mut old = UBWAgent::client().context("Failed to reconnect to the agent")?;

    // One from before 0.9.0 has a session that can't be renewed, but also the
    // password. We're the last to use it: it isn't kept from here on.
    if let Ok(credentials) = old.credentials_fetch() {
        match BwSession::log_in(&credentials.email, &credentials.server_url, &credentials.password) {
            Ok(session) => return Ok(Some(session)),
            Err(e) => warn!("Unable to log in for the new agent ({e}): it will ask for the password again"),
        }
    }

    Ok(old.session_load().ok())
}

/// Start an agent from our own binary with the old one's session, and return a
/// connection to it.
fn replace() -> Result<UBWAgent> {
    let exe = env::current_exe().context("Failed to determine path to current executable")?;
    let hand_over = HandOver::new(|| Ok(older_session()?.map(|session| session.clone())))?;

    upgrade::start(&exe, &hand_over, true, HAND_OVER_WAIT)?;

    let agent = wait_until_replaced(SPAWN_WAIT).context("The new agent doesn't answer")?;

    info!("replaced the agent with version {UBW_APP_VERSION}");

    //
    // The old agent only gives what it takes to renew the session to a binary
    // it finds in its own place. Any process can ask for the rest, as we did.
    //
    if hand_over.session().is_some_and(|session| session.auth.refresh_token.is_none()) {
        eprintln!(
            "The agent was replaced by version {UBW_APP_VERSION}, which can't renew the old one's session: it will log \
             out when that expires, within hours. To log in again now, run `ubw auth --force`."
        );
    }

    Ok(agent)
}

/// Stop the older agent, which left us what's on our standard input. None if
/// there already is one that isn't older than us.
pub fn take_over() -> Result<Option<HandOver>> {
    let handed_over = HandOver::from_stdin()?;

    // A mistake in there is better found while the old one still runs.
    AgentConfig::load()?;

    if let Ok(mut old) = UBWAgent::client() {
        if old.version().is_ok_and(|version| !is_older(&version, UBW_APP_VERSION)) {
            info!("the agent was already replaced");
            return Ok(None);
        }

        // Again, a new connection
        UBWAgent::client()
            .and_then(|mut old| old.quit())
            .context("Failed to stop the agent")?;

        // We can only bind the sockets once the old one let go.
        wait_until_stopped()?;
    }

    Ok(Some(handed_over))
}

/// Wait for the old agent's process to end. Its socket going quiet isn't
/// enough: on macOS that's a file it removes on the way out, and the new
/// agent can't start until the old one's lock on the pid file is gone.
fn wait_until_stopped() -> Result<()> {
    let pid_file = agent_pid_file()?;

    for _ in 0..STOP_WAIT.as_millis().div_ceil(POLL.as_millis()) {
        if UBWAgent::client().is_err() && !is_locked(&pid_file)? {
            return Ok(());
        }
        thread::sleep(POLL);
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
