use std::{
    env, fs,
    path::Path,
    process::Command,
    sync::mpsc::{self, Sender},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::Args;
use log::{error, info, warn};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};
use ubitwarden_agent::agent::UBWAgent;

use crate::{
    commands::agent::{
        ShutdownReason, client::connect, config::AgentConfig, credentials::CacheServer, hand_over::HandOver,
        secrets::Secrets, signal_shutdown, ssh::SshAgentServer, upgrade,
    },
    common::UBW_APP_VERSION,
};

/// How long a freshly spawned agent gets to start answering, and how often
/// we check. Often enough that starting one, or replacing an older one, is
/// over in the time it takes to notice.
pub(super) const SPAWN_WAIT: Duration = Duration::from_secs(5);
const SPAWN_POLL: Duration = Duration::from_millis(50);

#[derive(Args)]
pub struct AgentArgs {
    /// server url
    #[arg(short, long)]
    pub stop: bool,

    /// stay in the foreground
    #[arg(short, long)]
    pub foreground: bool,

    /// replace the running agent, with the session on the standard input
    #[arg(long, hide = true, conflicts_with_all = ["stop", "foreground"])]
    pub take_over: bool,
}

/// Watch for the signals we care about on a thread of its own.
///
/// SIGHUP is logged and ignored, the other two bring the daemon down.
fn signal_handlers(shutdown: &Sender<ShutdownReason>) -> Result<()> {
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM]).context("Failed to install signal handlers")?;

    for signal in &mut signals {
        match signal {
            SIGHUP => info!("ignoring SIGHUP"),
            SIGINT => {
                signal_shutdown(shutdown, ShutdownReason::Signal("SIGINT"));
                return Ok(());
            }
            SIGTERM => {
                signal_shutdown(shutdown, ShutdownReason::Signal("SIGTERM"));
                return Ok(());
            }
            other => warn!("ignoring unexpected signal {other}"),
        }
    }

    Ok(())
}

fn unlink_socket(socket_path: &Path) {
    if !socket_path.exists() {
        return;
    }

    info!("Deleting {}", socket_path.display());

    if let Err(e) = fs::remove_file(socket_path) {
        error!("Unable to delete {} ({e})", socket_path.display());
    }
}

/// Run both listeners until something asks us to stop.
///
/// The listeners and their clients each get a thread and a [`Sender`]. The main
/// thread parks on the receiver, which is the one place a shutdown can be
/// decided, and returning from here ends the process along with those threads.
///
/// `handed_over` is from the agent we take over from, if there's one.
pub fn cache_server(handed_over: Option<HandOver>) -> Result<()> {
    info!("{}", "-".repeat(80));
    info!("starting the server version {UBW_APP_VERSION}");

    let config = AgentConfig::load()?;

    //
    // Before any thread, which the kernel's keyring asks for
    //
    let secrets = Secrets::new(&config)?;

    let creds_server = CacheServer::new(secrets.clone()).context("Failed to initialize credentials cache server")?;
    let ssh_server = SshAgentServer::new(secrets.clone(), config).context("Failed to initialize ssh-agent server")?;

    //
    // Now that the sockets are there, and before answering on them: a logout
    // from here on waits for us, and an earlier one left its mark
    //
    if let Some(session) = handed_over.and_then(HandOver::into_session) {
        secrets.log_in(&session).context("Failed to keep the session handed over")?;
    }

    let creds_socket = creds_server.socket_path().map(Path::to_path_buf);
    let ssh_socket = ssh_server.socket_path().to_path_buf();

    let (shutdown_tx, shutdown_rx) = mpsc::channel();

    let signals_tx = shutdown_tx.clone();
    thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            if let Err(e) = signal_handlers(&signals_tx) {
                error!("signal handler failed ({e})");
            }
        })
        .context("Failed to spawn the signal thread")?;

    let creds_tx = shutdown_tx.clone();
    thread::Builder::new()
        .name("creds-listener".into())
        .spawn(move || creds_server.accept_loop(&creds_tx))
        .context("Failed to spawn the credentials listener thread")?;

    thread::Builder::new()
        .name("ssh-listener".into())
        .spawn(move || ssh_server.accept_loop(&shutdown_tx))
        .context("Failed to spawn the ssh-agent listener thread")?;

    secrets.spawn_timer()?;

    //
    // Hand over to a newer ubw once one is installed. Without the watcher, the
    // next ubw command still does it.
    //
    if let Err(e) = upgrade::spawn_watcher(secrets) {
        warn!("not watching for a newer ubw ({e:#})");
    }

    //
    // Nothing left to do but wait for a reason to leave
    //
    match shutdown_rx.recv() {
        Ok(reason) => info!("shutting down: {reason}"),
        Err(e) => error!("every shutdown sender is gone ({e})"),
    }

    //
    // Linux uses an abstract socket for the cache, which has no file to remove
    //
    if let Some(creds_socket) = &creds_socket {
        unlink_socket(creds_socket);
    }
    unlink_socket(&ssh_socket);

    Ok(())
}

////////////////////////////////////////////////////////////////////////////////
// PUBLIC
////////////////////////////////////////////////////////////////////////////////

pub fn spawn_server() -> Result<UBWAgent> {
    //
    // The agent has nowhere to show what's wrong with its settings, we do
    //
    AgentConfig::load()?;

    let self_exe = env::current_exe().context("Failed to determine path to current executable")?;

    info!("spawning {}", self_exe.display());

    Command::new(&self_exe)
        .arg("-v")
        .arg("agent")
        .spawn()
        .with_context(|| format!("Failed to spawn server process at {}", self_exe.display()))?;

    //
    // wait until we can ping it
    //
    for _ in 0..SPAWN_WAIT.as_millis().div_ceil(SPAWN_POLL.as_millis()) {
        if let Ok(a) = UBWAgent::client() {
            return Ok(a);
        }
        thread::sleep(SPAWN_POLL);
    }

    bail!("Failed to connect to credential server after {SPAWN_WAIT:?}")
}

pub fn command_agent(args: &AgentArgs) -> Result<()> {
    match UBWAgent::client() {
        Ok(mut v) => {
            //
            // server is running
            //
            if args.stop {
                warn!("stopping the server");
                v.quit()?;

                // Wait until ping fails
                for _ in 0..20 {
                    if UBWAgent::client().is_err() {
                        info!("server stopped");
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(100));
                }

                bail!("Unable to stop server");
            }

            //
            // Already running: replaced if it's older than us
            //
            drop(v);
            connect()?;
            Ok(())
        }
        Err(_) => {
            //
            // server is NOT running
            //
            if args.stop {
                // nothing to do
                info!("server is not running");
                Ok(())
            } else {
                //
                // start the server. this blocks!
                //
                cache_server(None)?;
                Ok(())
            }
        }
    }
}
