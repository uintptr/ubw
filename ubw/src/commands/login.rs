use crate::{
    commands::{agent::client::connect, auth::login_from_cache},
    common::read_field,
};
use anyhow::{Context, Result, bail};
use std::io::{Write, stdout};
use ubitwarden::{api::BwApi, api_types::BwCipherType, error::Error, item::BwField, session::BwSession};

pub fn command_totp<I>(id: I) -> Result<()>
where
    I: AsRef<str>,
{
    if let Err(e) = login_from_cache() {
        bail!("Not logged in ({e})");
    }

    let mut agent = connect()?;

    let session = agent.session_load()?;

    let api = BwApi::new(&session.email, &session.server_url)?;

    let cipher = api.login(&session.auth, id.as_ref())?;

    if let Some(totp) = read_field(&session, &cipher, BwField::Totp)? {
        let totp =
            BwSession::totp_code(&*totp).with_context(|| format!("could not read the totp of cipher {}", cipher.id))?;
        println!("totp: {totp}");
    }

    Ok(())
}

pub fn command_password<I>(id: I) -> Result<()>
where
    I: AsRef<str>,
{
    if let Err(e) = login_from_cache() {
        bail!("Not logged in ({e})");
    }

    let mut agent = connect()?;

    let session = agent.session_load()?;

    let api = BwApi::new(&session.email, &session.server_url)?;

    let cipher = api.cipher(&session.auth, id.as_ref())?;

    if cipher.cipher_type != BwCipherType::Login {
        return Err(Error::LoginNotFound.into());
    }

    let pass = read_field(&session, &cipher, BwField::Password)?.ok_or(Error::PasswordNotFound)?;

    let mut stdout = stdout();
    // can't safely use the println! macro
    stdout.write_all(pass.as_bytes())?;
    stdout.flush()?;
    Ok(())
}
