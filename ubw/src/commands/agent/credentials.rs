use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard, mpsc::Sender},
    thread,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use log::{error, info, warn};
use secrecy::zeroize::Zeroize;
use ubitwarden::{
    credentials::{BwAccount, BwCredentials},
    error::Error,
    session::BwSessionData,
};
use ubitwarden_agent::{
    agent::{UBWAgent, bind_cache_socket, cache_socket_cleanup_path, is_disconnect},
    messages::{ChannelRequest, ChannelResponse},
};

use crate::{
    commands::agent::{
        ShutdownReason, signal_shutdown,
        ssh::SshKeyCache,
        storage::{CredStorage, CredStorageTrait},
    },
    common::UBW_APP_VERSION,
};

#[derive(Args)]
pub struct CacheArgs {
    /// server url
    #[arg(short, long)]
    pub stop: bool,
}

struct ClientHandler {
    storage_lock: Arc<RwLock<CredStorage>>,
    ssh_keys: SshKeyCache,
}

pub struct CacheServer {
    listener: UnixListener,
    storage_lock: Arc<RwLock<CredStorage>>,
    ssh_keys: SshKeyCache,
    socket_path: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn get_peer_uid(client: &UnixStream) -> Result<u32> {
    use std::os::fd::AsRawFd;

    // SAFETY: ucred is three plain integers, for which zero is a valid value.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .context("Failed to compute socket credential structure size")?;

    // SAFETY: `client` keeps the descriptor open for the call, and `cred` and
    // `len` are live and ours alone. `len` is the size of `cred`, which is the
    // most the kernel writes to it.
    let ret = unsafe {
        libc::getsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };

    if ret == 0 {
        Ok(cred.uid)
    } else {
        Err(Error::ClientUidNotFound).context("getsockopt(SO_PEERCRED) failed - unable to get client credentials")
    }
}

#[cfg(target_os = "linux")]
fn verify_client(client: &UnixStream) -> Result<bool> {
    let self_uid = nix::unistd::getuid().as_raw();
    let client_uid = get_peer_uid(client)?;
    info!("client uid={client_uid}");
    Ok(self_uid == client_uid)
}

impl ClientHandler {
    pub fn new(storage_lock: Arc<RwLock<CredStorage>>, ssh_keys: SshKeyCache) -> Self {
        Self { storage_lock, ssh_keys }
    }

    /// Logging out goes for the SSH keys too. The ssh-agent keeps the ones it
    /// used, and would go on signing with them.
    fn forget_ssh_keys(&self) -> Result<()> {
        self.ssh_keys
            .write()
            .map_err(|_| anyhow!("SSH key cache lock was poisoned"))?
            .clear();

        Ok(())
    }

    fn read_store(&self) -> Result<RwLockReadGuard<'_, CredStorage>> {
        self.storage_lock
            .read()
            .map_err(|_| anyhow!("credential storage lock was poisoned"))
    }

    fn write_store(&self) -> Result<RwLockWriteGuard<'_, CredStorage>> {
        self.storage_lock
            .write()
            .map_err(|_| anyhow!("credential storage lock was poisoned"))
    }

    //
    // Session
    //
    fn session_store(&self, data: &BwSessionData) -> Result<ChannelResponse> {
        let mut session_string = serde_json::to_string(data)?;

        let mut store = self.write_store()?;

        let success = store.add("session", &session_string).is_ok();

        session_string.zeroize();

        Ok(ChannelResponse::Status(success))
    }

    fn session_fetch(&self) -> Result<ChannelResponse> {
        let store = self.read_store()?;

        let res = if let Some(mut session_string) = store.get("session") {
            let session: BwSessionData = serde_json::from_str(&session_string)?;
            session_string.zeroize();
            ChannelResponse::SessionFetch(session)
        } else {
            ChannelResponse::Error("Not Found".to_string())
        };

        Ok(res)
    }

    fn session_delete(&self) -> Result<ChannelResponse> {
        let mut store = self.write_store()?;

        store.remove("session");

        self.forget_ssh_keys()?;

        Ok(ChannelResponse::Status(true))
    }

    //
    // Credentials
    //

    fn credentials_fetch(&self) -> Result<ChannelResponse> {
        let store = self.read_store()?;

        let res = if let Some(mut creds_string) = store.get("credentials") {
            let creds: BwCredentials = serde_json::from_str(&creds_string)?;
            creds_string.zeroize();
            ChannelResponse::CredentialsFetch(creds)
        } else {
            ChannelResponse::Error("Not Found".to_string())
        };

        Ok(res)
    }

    fn account(&self) -> Result<ChannelResponse> {
        let store = self.read_store()?;

        let res = match store.get("account") {
            Some(account) => ChannelResponse::Account(serde_json::from_str(&account)?),
            None => ChannelResponse::Error("Not Found".to_string()),
        };

        Ok(res)
    }

    fn credentials_delete(&self) -> Result<ChannelResponse> {
        let mut store = self.write_store()?;

        store.remove("credentials");
        store.remove("account");

        self.forget_ssh_keys()?;

        Ok(ChannelResponse::Status(true))
    }

    fn credentials_store(&self, creds: &BwCredentials) -> Result<ChannelResponse> {
        let mut creds_string = serde_json::to_string(creds)?;
        let mut store = self.write_store()?;

        //
        // On its own as well, so telling whose they are doesn't involve the
        // password
        //
        let account = serde_json::to_string(&BwAccount {
            email: creds.email.clone(),
            server_url: creds.server_url.clone(),
        })?;

        let success = store.add("credentials", &creds_string).is_ok() && store.add("account", &account).is_ok();

        creds_string.zeroize();

        Ok(ChannelResponse::Status(success))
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

            let res = match req {
                ChannelRequest::Hello { .. } => bail!("Out of order"),
                ChannelRequest::Stop => break Err(Error::Shutdown.into()),
                //
                // Session
                //
                ChannelRequest::SessionStore(data) => self.session_store(&data)?,
                ChannelRequest::SessionFetch => self.session_fetch()?,
                ChannelRequest::SessionDelete => self.session_delete()?,
                //
                // Credentials
                //
                ChannelRequest::CredentialsDelete => self.credentials_delete()?,
                ChannelRequest::CredentialsFetch => self.credentials_fetch()?,
                ChannelRequest::CredentialsStore(creds) => self.credentials_store(&creds)?,
                ChannelRequest::Account => self.account()?,
                ChannelRequest::Version => ChannelResponse::Version(UBW_APP_VERSION.to_string()),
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
    /// `ssh_keys` are the ones the ssh-agent keeps, to clear when logging out.
    pub fn new(ssh_keys: SshKeyCache) -> Result<Self> {
        info!("binding unix socket");

        let listener = bind_cache_socket().context("Failed to bind the credentials cache socket")?;

        let socket_path = cache_socket_cleanup_path().context("Failed to determine socket path")?;

        let storage_lock = Arc::new(RwLock::new(
            CredStorage::new().context("Failed to initialize credential storage")?,
        ));

        Ok(Self {
            listener,
            storage_lock,
            ssh_keys,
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

            let handler = ClientHandler::new(Arc::clone(&self.storage_lock), Arc::clone(&self.ssh_keys));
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
    use rsa::rand_core::OsRng;
    use ssh_agent_lib::ssh_key::{Algorithm, PrivateKey};

    use super::*;

    fn handler() -> Result<ClientHandler> {
        Ok(ClientHandler::new(
            Arc::new(RwLock::new(CredStorage::new()?)),
            SshKeyCache::default(),
        ))
    }

    fn credentials() -> BwCredentials {
        BwCredentials {
            email: "joe@example.com".into(),
            password: "hunter2".into(),
            server_url: "https://bw.example.com".into(),
        }
    }

    #[test]
    fn the_account_is_known_while_logged_in() -> Result<()> {
        let handler = handler()?;
        assert!(matches!(handler.account()?, ChannelResponse::Error(_)));

        handler.credentials_store(&credentials())?;

        let ChannelResponse::Account(account) = handler.account()? else {
            bail!("no account");
        };
        assert!(account.is("joe@example.com", "https://bw.example.com"));

        handler.credentials_delete()?;
        assert!(matches!(handler.account()?, ChannelResponse::Error(_)));

        Ok(())
    }

    #[test]
    fn logging_out_forgets_the_ssh_keys() -> Result<()> {
        let handler = handler()?;
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)?;
        let cached = || handler.ssh_keys.read().map_or_default(|keys| keys.len());
        let used = || {
            handler
                .ssh_keys
                .write()
                .map_or_default(|mut keys| keys.insert("key".into(), key.clone()))
        };

        // `ubw logout` sends one, then the other, and a key can be used in between
        used();
        assert_eq!(cached(), 1);
        handler.credentials_delete()?;
        assert_eq!(cached(), 0);

        used();
        handler.session_delete()?;
        assert_eq!(cached(), 0);

        Ok(())
    }
}
