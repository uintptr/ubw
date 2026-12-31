use std::env;

use anyhow::{Result, bail};
use log::{LevelFilter, info, warn};
use rstaples::logging::StaplesLogger;
use ubitwarden_agent::harden::protect_memory;
use ubw_moz::{
    data::{init_data_dir, init_private_file},
    moz::{moz_install, moz_uninstall},
    proxy::moz_proxy,
};

fn init_logging() -> Result<()> {
    let data_dir = init_data_dir()?;

    let log_file = data_dir.join("proxy.log");

    //
    // the logger appends to it with the default umask, which would leave a new
    // one (or one from an older release) readable by every local account
    //
    init_private_file(&log_file)?;

    StaplesLogger::new()
        .with_colors()
        .with_log_level(LevelFilter::Debug)
        .with_log_file(&log_file)
        .start();

    info!("logging to {}", log_file.display());

    Ok(())
}

fn main() -> Result<()> {
    init_logging()?;

    //
    // the vault's key goes through here on its way to the extension
    //
    if let Err(e) = protect_memory() {
        warn!("unable to protect our memory from other processes ({e})");
    }

    for (i, a) in env::args().enumerate() {
        info!("{i}: {a}");
    }

    let args: Vec<String> = env::args().collect();

    if 2 == args.len()
        && let Some(command) = args.get(1)
    {
        match command.as_str() {
            "install" => moz_install(),
            "uninstall" => moz_uninstall(),
            _ => bail!("Unknown command {command}"),
        }
    } else {
        moz_proxy()
    }
}
