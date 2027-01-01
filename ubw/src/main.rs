use std::{fs, os::unix::fs::OpenOptionsExt};

use clap::{Parser, Subcommand};

use anyhow::{Context, Result};
use daemonize::Daemonize;
use log::{LevelFilter, error, warn};
use rstaples::logging::StaplesLogger;
use ubitwarden_agent::{agent::UBWAgent, harden::protect_memory};

use ubw::{
    commands::{
        agent::{
            client::take_over,
            config::AgentConfig,
            server::{AgentArgs, cache_server, command_agent},
        },
        auth::{AuthArgs, command_auth, command_logins, command_logout},
        ciphers::{CiphersArgs, command_cipher, command_ciphers},
        login::{command_password, command_totp},
        notes::{NotesArgs, command_notes},
        ssh::{SshKeysArgs, command_ssh_keys},
        upgrade::{UpgradeArgs, command_upgrade},
        xss::{XSecureLockArgs, command_xsecurelock},
    },
    common::{IdArgs, UBW_DATA_DIR, agent_pid_file},
};

#[derive(Subcommand)]
pub enum Commands {
    /// Cache Server
    Agent(AgentArgs),
    /// Create a new session
    Auth(AuthArgs),
    /// List ciphers
    Ciphers(CiphersArgs),
    /// Pull cipher
    Cipher(IdArgs),
    /// Pull the TOTP for the specified id
    Totp(IdArgs),
    /// Pull the password for the specified id
    Password(IdArgs),
    /// List secure notes, show their text, or create one
    Notes(NotesArgs),
    /// List SSH keys, or create one
    SshKeys(SshKeysArgs),
    /// List Logins
    Logins,
    /// Logout
    Logout,
    /// xsecurelock
    XSecureLock(XSecureLockArgs),
    /// Upgrade ubw to the latest release
    Upgrade(UpgradeArgs),
}

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct UserArgs {
    /// verbose
    #[arg(short, long)]
    pub verbose: bool,

    /// Command
    #[command(subcommand)]
    pub command: Commands,
}

fn run(args: UserArgs) -> Result<()> {
    match args.command {
        Commands::Auth(auth) => command_auth(&auth),
        Commands::Agent(a) => command_agent(&a),
        Commands::Ciphers(a) => command_ciphers(&a),
        Commands::Cipher(cipher) => command_cipher(cipher.id),
        Commands::Totp(totp) => command_totp(totp.id),
        Commands::Password(pass) => command_password(pass.id),
        Commands::Notes(a) => command_notes(&a),
        Commands::SshKeys(a) => command_ssh_keys(&a),
        Commands::Logins => command_logins(),
        Commands::Logout => command_logout(),
        Commands::XSecureLock(xss) => command_xsecurelock(&xss),
        Commands::Upgrade(a) => command_upgrade(&a),
    }
}

fn daemonize() -> Result<()> {
    //
    // Its settings first: from here on, nobody sees what's wrong with them
    //
    AgentConfig::load()?;

    let home_dir = dirs::home_dir().context("Failed to determine home directory")?;

    let data_dir = dirs::data_dir().context("Failed to determine data directory")?;
    let data_dir = data_dir.join(UBW_DATA_DIR);

    //
    // create it if it doesn't already exist
    //
    if !data_dir.exists()
        && let Err(e) = fs::create_dir_all(&data_dir)
    {
        error!("unable to create {} ({e})", data_dir.display());
    }

    //
    // Using a pid file will protect us from spawning multiple servers
    //
    let pid_file = agent_pid_file()?;
    let stdout_file = data_dir.join("agent.stdout");
    let stderr_file = data_dir.join("agent.stderr");

    let stdout = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&stdout_file)
        .with_context(|| format!("Failed to open stdout log file at {}", stdout_file.display()))?;

    let stderr = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&stderr_file)
        .with_context(|| format!("Failed to open stderr log file at {}", stderr_file.display()))?;

    Daemonize::new()
        .pid_file(pid_file)
        .chown_pid_file(true)
        .working_directory(home_dir)
        .umask(0o077)
        .stdout(stdout)
        .stderr(stderr)
        .start()
        .context("Failed to daemonize agent process")?;
    Ok(())
}

fn main() -> Result<()> {
    let args = UserArgs::parse();

    let log_level = if args.verbose {
        LevelFilter::Info
    } else {
        LevelFilter::Error
    };

    StaplesLogger::new().with_colors().with_log_level(log_level).start();

    //
    // Best done before there's anything to protect
    //
    if let Err(e) = protect_memory() {
        warn!("unable to protect our memory from other processes ({e})");
    }

    //
    // From here to its last line, it's the agent that replaces the running one
    //
    if let Commands::Agent(a) = &args.command
        && a.take_over
    {
        let Some(handed_over) = take_over()? else { return Ok(()) };
        daemonize()?;
        return cache_server(Some(handed_over));
    }

    if let Commands::Agent(a) = &args.command
        && !a.foreground
        && !a.stop
        && UBWAgent::client().is_err()
    {
        //
        // Not stopping, not in the foreground, and none running yet. With one
        // running, command_agent replaces it if it's older than us.
        //
        daemonize()?;
    }

    run(args)
}
