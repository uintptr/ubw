use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::mpsc::Sender,
    thread,
};

use anyhow::{Context, Result, bail};
use clap::Args;
use log::{error, info, warn};
use ubitwarden::error::Error;
use ubitwarden_agent::{
    agent::{UBWAgent, bind_cache_socket, cache_socket_cleanup_path, is_disconnect},
    messages::{ChannelRequest, ChannelResponse, NOT_FOUND},
};
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use crate::commands::agent::peer;
use crate::{
    commands::agent::{ShutdownReason, secrets::Secrets, signal_shutdown},
    common::UBW_APP_VERSION,
};

#[derive(Args)]
pub struct CacheArgs {
    /// server url
    #[arg(short, long)]
    pub stop: bool,
}

struct ClientHandler {
    secrets: Secrets,
}

pub struct CacheServer {
    listener: UnixListener,
    secrets: Secrets,
    socket_path: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn verify_client(client: &UnixStream) -> Result<bool> {
    let self_uid = nix::unistd::getuid().as_raw();
    let client_uid = peer::uid(client)?;
    info!("client uid={client_uid}");
    Ok(self_uid == client_uid)
}

impl ClientHandler {
    pub fn new(secrets: Secrets) -> Self {
        Self { secrets }
    }

    /// Any of the user's processes can ask for this one, so the refresh token
    /// stays here: it's good for a month, and longer each time it's used.
    fn session_fetch(&self) -> Result<ChannelResponse> {
        Ok(match self.secrets.session()? {
            Some(mut session) => {
                session.auth.refresh_token.zeroize();
                ChannelResponse::SessionFetch(session)
            }
            None => ChannelResponse::Error(NOT_FOUND.to_string()),
        })
    }

    fn account(&self) -> Result<ChannelResponse> {
        Ok(match self.secrets.account()? {
            Some(account) => ChannelResponse::Account(account),
            None => ChannelResponse::Error(NOT_FOUND.to_string()),
        })
    }

    fn respond(&self, request: &ChannelRequest) -> Result<ChannelResponse> {
        match request {
            ChannelRequest::Hello { .. } => bail!("Out of order"),
            ChannelRequest::Stop => Err(Error::Shutdown.into()),
            ChannelRequest::SessionStore(session) => {
                self.secrets.log_in(session)?;
                Ok(ChannelResponse::Status(true))
            }
            ChannelRequest::SessionFetch => self.session_fetch(),
            //
            // `ubw logout` sends both, for agents that kept the password
            //
            ChannelRequest::SessionDelete | ChannelRequest::CredentialsDelete => {
                self.secrets.forget()?;
                Ok(ChannelResponse::Status(true))
            }
            ChannelRequest::CredentialsFetch | ChannelRequest::CredentialsStore(_) => {
                bail!("the agent doesn't keep the password since 0.9.0")
            }
            ChannelRequest::Account => self.account(),
            ChannelRequest::Version => Ok(ChannelResponse::Version(UBW_APP_VERSION.to_string())),
        }
    }

    fn client_handler(&self, client: UnixStream) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let verified = verify_client(&client).context("Client verification failed for incoming connection")?;
            if !verified {
                error!("Verification failed");
                return Err(Error::ClientVerificationFailure.into());
            }
        }

        let mut client = UBWAgent::server(client).context("Failed to initialize server protocol handler for client")?;

        info!("waiting for requests");

        //
        // A client asking for the password keeps checking whether another one
        // got it, so an exchange like the last one isn't logged again.
        //
        let mut last = (String::new(), String::new());

        loop {
            let req = match client.get_request() {
                Ok(req) => req,
                //
                // A client that is done with us just closes the socket
                //
                Err(Error::Io(e)) if is_disconnect(&e) => break Ok(()),
                Err(e) => return Err(e).context("Failed to receive request from client"),
            };

            let request = req.to_string();

            if request != last.0 {
                info!("Request: {request}");
            }

            let res = match self.respond(&req) {
                Ok(res) => res,
                Err(e) if matches!(e.downcast_ref(), Some(Error::Shutdown)) => break Err(e),
                Err(e) => {
                    error!("{request} failed ({e:#})");
                    ChannelResponse::Error(format!("{e:#}"))
                }
            };

            let exchange = (request, res.to_string());

            if exchange != last {
                info!("Response: {}", exchange.1);
                last = exchange;
            }

            client.send_response(&res)?;
        }
    }
}

impl CacheServer {
    pub fn new(secrets: Secrets) -> Result<Self> {
        info!("binding unix socket");

        let listener = bind_cache_socket().context("Failed to bind the credentials cache socket")?;

        let socket_path = cache_socket_cleanup_path().context("Failed to determine socket path")?;

        Ok(Self {
            listener,
            secrets,
            socket_path,
        })
    }

    /// The socket to unlink at shutdown, or `None` when the platform doesn't
    /// keep one on disk.
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Serve clients until the listener breaks.
    ///
    /// Every client gets its own thread: a client can hold its connection open
    /// across an interactive password prompt, and the ssh-agent side of the
    /// daemon is itself a client, so serving them one at a time would deadlock.
    pub fn accept_loop(&self, shutdown: &Sender<ShutdownReason>) {
        loop {
            info!("accepting clients");

            let client = match self.listener.accept() {
                Ok((client, _)) => client,
                Err(e) => {
                    error!("accept failure ({e})");
                    signal_shutdown(shutdown, ShutdownReason::ListenerFailed("credentials"));
                    return;
                }
            };

            let handler = ClientHandler::new(self.secrets.clone());
            let shutdown = shutdown.clone();

            let spawned = thread::Builder::new()
                .name("creds-client".into())
                .spawn(move || handle_client(&handler, client, &shutdown));

            if let Err(e) = spawned {
                error!("unable to spawn a client thread ({e})");
            }
        }
    }
}

fn handle_client(handler: &ClientHandler, client: UnixStream, shutdown: &Sender<ShutdownReason>) {
    let ret = handler.client_handler(client);

    warn!("client disconnected");

    if let Err(e) = ret {
        if let Some(Error::Shutdown) = e.downcast_ref::<Error>() {
            signal_shutdown(shutdown, ShutdownReason::StopRequested);
        } else {
            error!("{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use ubitwarden::credentials::BwCredentials;

    use super::*;
    use crate::commands::agent::secrets::tests::{secrets, session};

    fn handler() -> Result<ClientHandler> {
        let handler = ClientHandler::new(secrets()?);
        handler.respond(&ChannelRequest::SessionStore(session(0)?))?;

        Ok(handler)
    }

    #[test]
    fn the_account_is_known_while_logged_in() -> Result<()> {
        // Whichever `ubw logout` sends first
        for logout in [ChannelRequest::SessionDelete, ChannelRequest::CredentialsDelete] {
            let handler = handler()?;

            let ChannelResponse::Account(account) = handler.respond(&ChannelRequest::Account)? else {
                bail!("no account");
            };
            assert!(account.is("joe@example.com", "https://bw.example.com"));

            handler.respond(&logout)?;

            for request in [ChannelRequest::Account, ChannelRequest::SessionFetch] {
                let response = handler.respond(&request)?;
                assert!(matches!(response, ChannelResponse::Error(e) if e == NOT_FOUND));
            }
        }

        Ok(())
    }

    #[test]
    fn the_refresh_token_stays_with_the_agent() -> Result<()> {
        let handler = handler()?;

        let ChannelResponse::SessionFetch(session) = handler.respond(&ChannelRequest::SessionFetch)? else {
            bail!("no session");
        };

        assert_eq!(session.auth.access_token, "access");
        assert_eq!(session.auth.refresh_token, None);

        // But it's still there to renew the session with
        let kept = handler.secrets.session_as_is()?.context("no session")?;
        assert_eq!(kept.auth.refresh_token.as_deref(), Some("refresh"));

        Ok(())
    }

    #[test]
    fn the_password_is_neither_taken_nor_given() -> Result<()> {
        let handler = handler()?;

        let credentials = BwCredentials {
            email: "joe@example.com".into(),
            password: "hunter2".into(),
            server_url: "https://bw.example.com".into(),
        };

        assert!(handler.respond(&ChannelRequest::CredentialsStore(credentials)).is_err());
        assert!(handler.respond(&ChannelRequest::CredentialsFetch).is_err());

        Ok(())
    }
}
