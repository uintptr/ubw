use std::{
    env, fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};

use clap::Args;

use anyhow::{Context, Result, bail};
use log::{error, info, warn};
use nix::sys::signal::SigSet;
use serde::{Deserialize, Serialize};
use ubitwarden::{api::BwApi, error::Error, item::BwField, session::BwSession};
use ubitwarden_agent::agent::{UBWAgent, is_disconnect};
use zeroize::Zeroizing;

use crate::{
    banner::render_banner,
    commands::agent::{
        client::{connect, connect_or_spawn},
        hand_over::mark_logout,
    },
    common::{UBW_APP_NAME, UBW_APP_VERSION, UBW_CONFIG_DIR, read_field},
    prompt::{self, PromptLock},
};

const LOGIN_FILE_NAME: &str = "login.json";
const UBW_LOGIN_ATTEMPTS: i8 = 3;

/// How often to check whether someone else logged in while we're asking.
const LOGIN_POLL: Duration = Duration::from_millis(500);

/// An agent can stop as we talk to it, when a newer one takes over. That's once.
const LOGOUT_ATTEMPTS: u32 = 3;

#[derive(Serialize, Deserialize)]
struct LoginConfigData {
    email: String,
    server_url: String,
}

#[derive(Args)]
pub struct AuthArgs {
    /// email address
    #[arg(short, long, env = "UBW_EMAIL")]
    pub email: Option<String>,

    /// server url
    #[arg(short, long, env = "UBW_SERVER_URL")]
    pub server_url: Option<String>,

    /// force
    #[arg(short, long)]
    pub force: bool,
}

impl LoginConfigData {
    pub fn new<E, U>(email: E, server_url: U) -> Self
    where
        E: AsRef<str>,
        U: AsRef<str>,
    {
        Self {
            email: email.as_ref().to_string(),
            server_url: server_url.as_ref().to_string(),
        }
    }

    pub fn from_file() -> Result<Self> {
        let config_dir = dirs::config_dir().context("Unable to locate config directory")?;

        let config_file = config_dir.join(UBW_CONFIG_DIR).join(LOGIN_FILE_NAME);

        if !config_file.exists() {
            bail!("{} doesn't exist", config_file.display())
        }

        info!("reading: {}", config_file.display());

        let config_data = fs::read_to_string(&config_file)
            .with_context(|| format!("Failed to read login config from {}", config_file.display()))?;

        let config: Self = serde_json::from_str(&config_data).context("Invalid JSON format in login config file")?;

        Ok(config)
    }

    pub fn sync(&self) -> Result<()> {
        let config_dir = dirs::config_dir().context("Cannot sync login config: config directory not found")?;

        let config_dir = config_dir.join(UBW_CONFIG_DIR);

        if !config_dir.exists() {
            fs::create_dir_all(&config_dir)
                .with_context(|| format!("Failed to create config directory at {}", config_dir.display()))?;
        }

        let config_file = config_dir.join(LOGIN_FILE_NAME);

        let data = serde_json::to_string_pretty(self).context("Failed to serialize login config to JSON")?;

        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&config_file)
            .with_context(|| {
                format!(
                    "Failed to open login config file for writing: {}",
                    config_file.display()
                )
            })?;

        f.write_all(data.as_bytes())
            .with_context(|| format!("Failed to write login config to {}", config_file.display()))?;

        Ok(())
    }
}

/// Ask for the password until it's the right one, and log in with it.
///
/// Returns `None` if `logged_in` turns true first, see [`prompt::ask_password`].
fn ask_password_loop<E, U, L>(email: E, server_url: U, mut logged_in: L) -> Result<Option<BwSession>>
where
    E: AsRef<str>,
    U: AsRef<str>,
    L: FnMut() -> bool,
{
    let banner_text = format!("{UBW_APP_NAME} {UBW_APP_VERSION}");
    // With the prompt, out of the way of what the command prints
    eprint!("{}", render_banner(banner_text)?);

    for attempt in 1..=UBW_LOGIN_ATTEMPTS {
        //
        // helps with testing but not recommended
        //
        let password = if let Ok(password) = env::var("UBW_PASSWORD") {
            info!("using UBW_PASSWORD={:*<width$}", "", width = password.len());
            Zeroizing::new(password)
        } else {
            let account = format!("\x1b[1;35m{}\x1b[0m", email.as_ref());

            match prompt::ask_password(&account, &mut logged_in)? {
                Some(password) => password,
                None => return Ok(None),
            }
        };

        match BwSession::log_in(email.as_ref(), server_url.as_ref(), &password) {
            Ok(session) => return Ok(Some(session)),
            Err(e) => {
                if attempt == UBW_LOGIN_ATTEMPTS {
                    return Err(e).with_context(|| {
                        format!(
                            "Authentication failed for {} after {} attempts",
                            email.as_ref(),
                            UBW_LOGIN_ATTEMPTS
                        )
                    });
                }
            }
        }
    }

    // The last attempt returns, so only if there were none at all.
    bail!("No attempt was made to log in as {}", email.as_ref())
}

/// Whether the agent is logged in to this account. Another one doesn't count:
/// ours was asked for by name.
///
/// `agent` is the connection to use, made here if there's none. One that broke
/// is replaced, which happens when a newer agent takes over.
fn is_logged_in(agent: &mut Option<UBWAgent>, email: &str, server_url: &str) -> bool {
    for _ in 0..2 {
        if agent.is_none() {
            *agent = UBWAgent::client().ok();
        }

        match agent.as_mut().map(UBWAgent::account) {
            Some(Ok(account)) => return account.is(email, server_url),
            // Nobody is logged in, or there's no agent to ask
            Some(Err(Error::NotLoggedIn)) | None => return false,
            Some(Err(_)) => *agent = None,
        }
    }

    false
}

/// Keeps an eye on the agent while we're asking for the password.
///
/// It's on a thread of its own because the prompt gets Ctrl-C as a key. Waiting
/// for an agent that doesn't answer, it wouldn't get to it.
struct LoginWatch {
    logged_in: Arc<AtomicBool>,
    /// The thread ends once this is dropped.
    _running: Sender<()>,
}

impl LoginWatch {
    fn start(email: &str, server_url: &str) -> Result<Self> {
        let (running, stopped) = mpsc::channel();
        let logged_in = Arc::new(AtomicBool::new(false));

        let watch = Self {
            logged_in: Arc::clone(&logged_in),
            _running: running,
        };

        let email = email.to_string();
        let server_url = server_url.to_string();

        thread::Builder::new()
            .name("login-watch".into())
            .spawn(move || {
                // Signals are for the prompt, which is waiting to be interrupted
                if let Err(e) = SigSet::all().thread_block() {
                    error!("unable to block signals ({e})");
                }

                let mut agent = None;

                while stopped.recv_timeout(LOGIN_POLL) == Err(RecvTimeoutError::Timeout) {
                    logged_in.store(is_logged_in(&mut agent, &email, &server_url), Ordering::SeqCst);
                }
            })
            .context("Failed to spawn the login watcher thread")?;

        Ok(watch)
    }

    fn logged_in(&self) -> bool {
        self.logged_in.load(Ordering::SeqCst)
    }
}

/// Log the agent in, by asking for the password, and return a connection to it.
///
/// With several sessions asking at once, answering one of them is enough, the
/// others notice and carry on. Not with `force`, where the agent may well be
/// logged in already and the point is to do it again.
pub fn login(email: &str, server_url: &str, force: bool) -> Result<UBWAgent> {
    //
    // One at a time on the same terminal, until the agent is logged in:
    // that's when the next one finds out it doesn't need to ask.
    //
    let lock = PromptLock::open()?;
    let mut agent = None;

    loop {
        let our_turn = lock.try_lock()?;

        if !force && is_logged_in(&mut agent, email, server_url) {
            info!("logged in from another session");
            return connect_or_spawn();
        }

        if our_turn {
            break;
        }

        thread::sleep(LOGIN_POLL);
    }

    let watch = if force {
        None
    } else {
        Some(LoginWatch::start(email, server_url)?)
    };

    let session = ask_password_loop(email, server_url, || watch.as_ref().is_some_and(LoginWatch::logged_in))?;

    //
    // The agent can have been replaced while we were asking
    //
    let mut agent = connect_or_spawn()?;

    if let Some(session) = session {
        info!("storing the session");
        agent.session_store(&session)?;
    } else {
        info!("logged in from another session");
    }

    Ok(agent)
}

////////////////////////////////////////////////////////////////////////////////
// PUBLIC
////////////////////////////////////////////////////////////////////////////////

pub fn login_from_cache() -> Result<UBWAgent> {
    let mut agent = connect_or_spawn()?;

    let cache = LoginConfigData::from_file().context("No cached login configuration found")?;

    match agent.session_load() {
        Ok(_) => {}
        Err(Error::NotLoggedIn) => {
            agent = login(&cache.email, &cache.server_url, false)?;
            LoginConfigData::new(&cache.email, &cache.server_url).sync()?;
        }
        // Such as the server not answering, which a password won't help with
        Err(e) => return Err(e.into()),
    }

    Ok(agent)
}

pub fn command_logins() -> Result<()> {
    if let Err(e) = login_from_cache() {
        bail!("Not logged in ({e})");
    }

    let mut agent = connect().context("Failed to connect to credential cache")?;

    let session = agent.session_load().context("Failed to load session")?;

    let api = BwApi::new(&session.email, &session.server_url)
        .with_context(|| format!("Failed to initialize API client for {}", session.email))?;

    let ciphers = api.logins(&session.auth).context("Failed to fetch logins from server")?;

    let mut failed = 0usize;

    for c in &ciphers {
        match read_field(&session, c, BwField::Username) {
            Ok(Some(name)) => println!("* {} {}", c.id, *name),
            Ok(None) => {}
            Err(e) => {
                //
                // One unreadable login shouldn't cost us the whole listing
                //
                error!("{e:#}");
                failed = failed.saturating_add(1);
            }
        }
    }

    if failed > 0 {
        error!("{failed} of {} logins could not be decrypted", ciphers.len());
    }

    Ok(())
}

pub fn command_auth(args: &AuthArgs) -> Result<()> {
    let mut agent = connect_or_spawn()?;

    if !args.force {
        //
        // unless force is specifed, we'll check that the agent is logged in
        // and bail if it is.
        //
        // This way "ubw login" can be used multiple times without prompting
        //
        match agent.session_load() {
            Err(Error::NotLoggedIn) => {}
            Ok(_) => {
                info!("already authenticated");
                return Ok(());
            }
            Err(e) => {
                warn!("already authenticated, but: {e}");
                return Ok(());
            }
        }
    }

    let cache = LoginConfigData::from_file();

    let email = if let Some(email) = &args.email {
        email
    } else if let Ok(file) = &cache {
        &file.email
    } else {
        bail!("missing email");
    };

    let server_url = if let Some(server_url) = &args.server_url {
        server_url
    } else if let Ok(file) = &cache {
        &file.server_url
    } else {
        bail!("missing server url");
    };

    info!("using {email} {server_url}");

    agent = login(email, server_url, args.force)?;
    agent.account()?;

    LoginConfigData::new(email, server_url).sync()
}

pub fn command_logout() -> Result<()> {
    //
    // First of all, for a new agent that's about to take over with the session
    //
    if let Err(e) = mark_logout() {
        error!("an agent that's being upgraded may stay logged in ({e:#})");
    }

    for _ in 0..LOGOUT_ATTEMPTS {
        let Ok(mut agent) = UBWAgent::client() else {
            //
            // not running nothing to do
            //
            info!("not running, nothing to do");
            return Ok(());
        };

        //
        // Either will do, except for an agent from before 0.9.0 that we haven't
        // replaced yet: it keeps the password as well
        //
        info!("deleting credentials and session");

        match agent.credentials_delete().and_then(|_| agent.delete_session()) {
            Ok(_) => return Ok(()),
            Err(Error::Io(e)) if is_disconnect(&e) => info!("the agent just stopped, looking for another"),
            Err(e) => return Err(e).context("Unable to delete the credentials and session"),
        }
    }

    bail!("The agent keeps closing the connection, it may still be logged in")
}
