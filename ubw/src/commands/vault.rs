//! Getting at what's in the vault, logging in first if need be.

use anyhow::{Context, Result, bail};
use log::info;
use ubitwarden::{
    api::{BwAccountInfo, BwApi},
    session::BwSession,
};

use crate::commands::{
    agent::client::connect,
    auth::{login, login_from_cache},
};

pub fn open_vault() -> Result<(BwSession, BwApi)> {
    if let Err(e) = login_from_cache() {
        bail!("Not logged in ({e})");
    }

    let mut agent = connect()?;

    let session = agent.session_load()?;

    let api = BwApi::new(&session.email, &session.server_url)?;

    Ok((session, api))
}

/// Like [`open_vault`], for storing a new item: with the key the account has now.
pub fn open_vault_to_store() -> Result<(BwSession, BwApi, BwAccountInfo)> {
    let (mut session, api) = open_vault()?;

    let account = api
        .account_info(&session.auth)
        .context("Failed to read the account's profile")?;

    // Nobody could open an item encrypted with a key the account no longer has,
    // and reading it back with that same key wouldn't tell.
    if !account.has_key_of(&session.auth) {
        info!("the account's key changed since we logged in, logging in again");

        // It takes the password: only that opens the new key. To the same
        // account, which isn't always the last one that `ubw auth` was for.
        session = login(&session.email, &session.server_url, true)
            .context("The account's key or password changed, and logging in again failed")?
            .session_load()?;
    }

    Ok((session, api, account))
}
