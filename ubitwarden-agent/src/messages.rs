use std::{
    fmt::Display,
    io::{Read, Write},
};

use serde::{Deserialize, Serialize};
use ubitwarden::{
    credentials::{BwAccount, BwCredentials},
    error::Result,
    session::BwSessionData,
};

use crate::channel::AgentChannelTrait;

/// The [`ChannelResponse::Error`] of an agent nobody logged in to.
pub const NOT_FOUND: &str = "Not Found";

#[derive(Serialize, Deserialize)]
pub enum ChannelRequest {
    /// The client's ephemeral X-Wing encapsulation key.
    Hello {
        encapsulation_key: Vec<u8>,
    },
    Stop,

    // session
    SessionDelete,
    /// The session, renewed if it had to be. It comes without its refresh token.
    SessionFetch,
    /// Log the agent in. The session has its refresh token here.
    SessionStore(BwSessionData),

    // credentials, which agents kept before 0.9.0. Later ones refuse the last
    // two, and forget the session on the first.
    CredentialsDelete,
    CredentialsFetch,
    CredentialsStore(BwCredentials),

    /// The agent's version, so a newer client can replace an older agent.
    /// Agents from before 0.6.1 don't know it and drop the connection.
    Version,

    /// The account the agent is logged in to.
    /// Agents from before 0.6.7 don't know it and drop the connection.
    Account,
}

impl Display for ChannelRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello { .. } => write!(f, "Hello"),
            Self::Stop => write!(f, "Stop"),
            Self::SessionDelete => write!(f, "SessionDelete"),
            Self::SessionFetch => write!(f, "SessionFetch"),
            Self::SessionStore(_) => write!(f, "SessionStore"),
            Self::CredentialsDelete => write!(f, "CredentialsDelete"),
            Self::CredentialsFetch => write!(f, "CredentialsFetch"),
            Self::CredentialsStore(_) => write!(f, "CredentialsStore"),
            Self::Version => write!(f, "Version"),
            Self::Account => write!(f, "Account"),
        }
    }
}

impl AgentChannelTrait for ChannelRequest {}

#[derive(Serialize, Deserialize)]
pub enum ChannelResponse {
    Status(bool),
    Error(String),
    /// The KEM ciphertext encapsulated to the client's key.
    Hello {
        ciphertext: Vec<u8>,
    },
    SessionFetch(BwSessionData),
    CredentialsFetch(BwCredentials),
    Version(String),
    Account(BwAccount),
}

impl Display for ChannelResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(status) => write!(f, "Status({status})"),
            Self::Error(err) => write!(f, "Error({err})"),
            Self::Hello { .. } => write!(f, "Hello"),
            Self::SessionFetch(_) => write!(f, "SessionFetch"),
            Self::CredentialsFetch(_) => write!(f, "CredentialsFetch"),
            Self::Version(version) => write!(f, "Version({version})"),
            Self::Account(_) => write!(f, "Account"),
        }
    }
}

impl AgentChannelTrait for ChannelResponse {}

pub fn send_message<S>(stream: &mut S, message: &ChannelRequest) -> Result<ChannelResponse>
where
    S: Read + Write,
{
    message.write(stream)?;

    let req: ChannelResponse = ChannelResponse::read(stream)?;

    Ok(req)
}
