//! Picking up a newly installed `ubw` without waiting for a `ubw` command.
//!
//! Installing a release replaces the file, not the running agent, and the
//! agent's everyday clients (`ssh`, `ssh-add`, `git`) never make the version
//! check in [`super::client`]. So the agent keeps an eye on the file it was
//! started from. Once a newer `ubw` is there, it runs `<path> agent
//! --take-over` and gives it the session on its standard input, which no other
//! process can read. That one stops this agent, and becomes the new one.

use std::{
    env, fs,
    io::{self, Read},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use log::{Level, error, info, log_enabled, warn};

use crate::{
    commands::agent::{client::is_older, hand_over::HandOver, secrets::Secrets},
    common::{UBW_APP_NAME, UBW_APP_VERSION},
};

/// How often the agent looks at its binary. A `stat` every couple of seconds
/// costs nothing, and the new agent is serving a few seconds after an install.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// How long a changed binary has to stay the same before we run it. A move
/// across file systems, like `install.sh`'s from a temporary directory, writes
/// the file in place, and a half-written binary is no use to us.
const SETTLE: Duration = Duration::from_secs(1);

/// How long the new binary gets to answer `-V`.
const VERSION_WAIT: Duration = Duration::from_secs(10);

/// How long the hand-over gets. It takes a few seconds: the old agent has two
/// to stop and the new one five to start. When it works, this process is gone
/// long before; a command still running after this is stuck, say on the pid
/// file's lock, and is killed so the watcher can carry on.
pub(super) const HAND_OVER_WAIT: Duration = Duration::from_secs(30);

/// How often to look at a child we're waiting for.
const CHILD_POLL: Duration = Duration::from_millis(100);

/// What tells one file at a path from another: a new file has a new inode,
/// one rewritten in place a new size or modification time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl FileId {
    fn of(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;

        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        })
    }

    /// The binary this process is running. On Linux, `/proc/self/exe` is that
    /// file even if it was already replaced. Elsewhere it's whatever is at the
    /// path, which this early on is the binary we started from.
    fn running(exe: &Path) -> io::Result<Self> {
        if cfg!(target_os = "linux") {
            Self::of(Path::new("/proc/self/exe"))
        } else {
            Self::of(exe)
        }
    }
}

/// The path a new `ubw` gets installed at. Linux names the binary of a
/// process `<path> (deleted)` once the file is replaced, which can happen
/// before we get to ask.
pub(in crate::commands) fn install_path(exe: PathBuf) -> PathBuf {
    if !cfg!(target_os = "linux") {
        return exe;
    }

    match exe.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
        Some(path) => PathBuf::from(std::ffi::OsStr::from_bytes(path)),
        None => exe,
    }
}

/// Wait for `child` to end, killing it if it's still running after `deadline`.
fn wait_or_kill(child: &mut Child, deadline: Duration) -> Result<ExitStatus> {
    let start = Instant::now();

    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }

        if start.elapsed() >= deadline {
            // Either can fail only if it ended in the meantime.
            let _ = child.kill();
            let _ = child.wait();
            bail!("still running after {deadline:?}, killed it");
        }

        thread::sleep(CHILD_POLL);
    }
}

/// The version in a `ubw -V` answer, like `ubw 0.6.4`. Anything else, such as
/// another program's, isn't a `ubw` we can hand over to.
fn parse_version(answer: &str) -> Option<&str> {
    match answer.split_whitespace().collect::<Vec<_>>().as_slice() {
        [name, version] if *name == UBW_APP_NAME => Some(version),
        _ => None,
    }
}

/// The version of the `ubw` at `exe`, from its `-V`.
pub(in crate::commands) fn version_of(exe: &Path) -> Result<String> {
    let mut child = Command::new(exe)
        .arg("-V")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to run {} -V", exe.display()))?;

    let status = wait_or_kill(&mut child, VERSION_WAIT).with_context(|| format!("{} -V", exe.display()))?;

    if !status.success() {
        bail!("{} -V failed ({status})", exe.display());
    }

    let mut answer = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout
            .read_to_string(&mut answer)
            .with_context(|| format!("Failed to read {} -V", exe.display()))?;
    }

    match parse_version(&answer) {
        Some(version) => Ok(version.to_string()),
        None => bail!("{} -V answered '{}', not a ubw version", exe.display(), answer.trim()),
    }
}

/// Start an agent from `exe` that takes over from the running one. Returns once
/// it's on its own, or failed to.
pub(super) fn start(exe: &Path, hand_over: &HandOver, verbose: bool, deadline: Duration) -> Result<()> {
    let mut command = Command::new(exe);

    if verbose {
        command.arg("-v");
    }

    let mut child = command
        .args(["agent", "--take-over"])
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to run {} agent", exe.display()))?;

    // Closed when it's written. One that doesn't read it shows in its status.
    let written = child
        .stdin
        .take()
        .context("The new agent has no input")
        .and_then(|mut stdin| hand_over.write(&mut stdin));

    let status = wait_or_kill(&mut child, deadline).with_context(|| format!("{} agent", exe.display()))?;

    if !status.success() {
        bail!("{} agent failed to take over ({status})", exe.display());
    }

    written
}

/// Hand over to the `ubw` now at `exe`, if it's newer than us.
fn upgrade(exe: &Path, secrets: &Secrets, deadline: Duration) -> Result<()> {
    let version = version_of(exe)?;

    if !is_older(UBW_APP_VERSION, &version) {
        info!(
            "{} changed, to version {version}: not newer than {UBW_APP_VERSION}, staying",
            exe.display()
        );
        return Ok(());
    }

    info!("{} is now version {version}: handing over to it", exe.display());

    //
    // When this works, we're gone before it returns. The new one logs where we
    // do, and as much.
    //
    let hand_over = HandOver::new(|| secrets.session_as_is())?;
    start(exe, &hand_over, log_enabled!(Level::Info), deadline)?;

    bail!("{} agent ended without replacing us", exe.display())
}

/// Check on the binary at `exe` until the process ends. `seen` is the last one
/// we looked at: each is looked at once, so a failed or refused hand-over isn't
/// retried until the file changes again.
fn watch(exe: &Path, mut seen: FileId, secrets: &Secrets) {
    let mut missing = false;

    loop {
        thread::sleep(CHECK_EVERY);

        let id = match FileId::of(exe) {
            Ok(id) => id,
            Err(e) => {
                if !missing {
                    warn!("{} is gone ({e}), waiting for a new one", exe.display());
                    missing = true;
                }
                continue;
            }
        };

        missing = false;

        if id == seen {
            continue;
        }

        //
        // Changed. Only look at it once it stops changing: an install may
        // still be writing it.
        //
        thread::sleep(SETTLE);

        if FileId::of(exe).ok() != Some(id) {
            continue;
        }

        seen = id;

        if let Err(e) = upgrade(exe, secrets, HAND_OVER_WAIT) {
            error!("Unable to hand over to the new {} ({e:#})", exe.display());
        }
    }
}

////////////////////////////////////////////////////////////////////////////////
// PUBLIC
////////////////////////////////////////////////////////////////////////////////

/// Watch the binary we were started from, on a thread of its own, and hand
/// over to a newer `ubw` once one is installed there.
pub fn spawn_watcher(secrets: Secrets) -> Result<()> {
    let exe = env::current_exe().context("Failed to determine path to current executable")?;
    let exe = install_path(exe);
    let running = FileId::running(&exe).with_context(|| format!("Failed to stat {}", exe.display()))?;

    info!("watching {} for a newer ubw", exe.display());

    thread::Builder::new()
        .name("upgrade-watcher".into())
        .spawn(move || watch(&exe, running, &secrets))
        .context("Failed to spawn the upgrade watcher thread")?;

    Ok(())
}

#[cfg(test)]
pub(in crate::commands) mod tests {
    use std::{
        os::unix::fs::PermissionsExt,
        process,
        sync::{Mutex, MutexGuard},
    };

    use super::*;
    use crate::commands::agent::secrets::tests::{secrets, session};

    /// Running a file that another thread's child still holds open for
    /// writing fails with "Text file busy", so the tests that write scripts
    /// and run them take turns.
    static SCRIPTS: Mutex<()> = Mutex::new(());

    /// A directory of its own for each test, removed when it's done.
    pub(in crate::commands) struct Scratch {
        dir: PathBuf,
        _turn: MutexGuard<'static, ()>,
    }

    impl Scratch {
        pub(in crate::commands) fn new(name: &str) -> Result<Self> {
            // A test that failed holding it poisons it, which is no reason
            // for the others to fail too.
            let turn = SCRIPTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

            let dir = env::temp_dir().join(format!("ubw-upgrade-{}-{name}", process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir)?;

            Ok(Self { dir, _turn: turn })
        }

        pub(in crate::commands) fn path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }

        /// A stand-in for an installed `ubw`: a script that answers `-V` with
        /// `version`, and keeps what it's handed when asked to take over.
        fn fake_ubw(&self, version: &str, agent: &str) -> Result<PathBuf> {
            let exe = self.path("ubw");
            let mark = self.path("agent-ran");
            let script = format!(
                "#!/bin/sh\n\
                 case \"$*\" in\n\
                 -V) echo '{version}' ;;\n\
                 *'agent --take-over') cat > '{}'; {agent} ;;\n\
                 *) exit 2 ;;\n\
                 esac\n",
                mark.display()
            );

            // A new file each time, as an install makes.
            let tmp = self.path("ubw.tmp");
            fs::write(&tmp, script)?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
            fs::rename(&tmp, &exe)?;

            Ok(exe)
        }

        fn agent_ran(&self) -> bool {
            self.path("agent-ran").exists()
        }

        fn handed_over(&self) -> Result<HandOver> {
            Ok(serde_json::from_str(&fs::read_to_string(self.path("agent-ran"))?)?)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn only_ubw_version_answers_are_read() {
        assert_eq!(parse_version("ubw 0.6.4\n"), Some("0.6.4"));
        assert_eq!(parse_version("ubw 1.0.0"), Some("1.0.0"));

        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("ubw"), None);
        assert_eq!(parse_version("ubwmoz 0.6.4"), None);
        assert_eq!(parse_version("ubw 0.6.4 extra"), None);
        assert_eq!(parse_version("OpenSSH_10.2p1"), None);
    }

    #[test]
    fn deleted_suffix_is_dropped_on_linux() {
        let replaced = install_path(PathBuf::from("/home/u/.local/bin/ubw (deleted)"));

        if cfg!(target_os = "linux") {
            assert_eq!(replaced, Path::new("/home/u/.local/bin/ubw"));
        } else {
            assert_eq!(replaced, Path::new("/home/u/.local/bin/ubw (deleted)"));
        }

        assert_eq!(install_path(PathBuf::from("/usr/bin/ubw")), Path::new("/usr/bin/ubw"));
    }

    #[test]
    fn replaced_and_rewritten_files_are_told_apart() -> Result<()> {
        let scratch = Scratch::new("file-id")?;
        let path = scratch.path("ubw");

        fs::write(&path, "one")?;
        let first = FileId::of(&path)?;
        assert_eq!(FileId::of(&path)?, first);

        // Rewritten in place: same inode, different size.
        fs::write(&path, "two!")?;
        let rewritten = FileId::of(&path)?;
        assert_eq!(rewritten.ino, first.ino);
        assert_ne!(rewritten, first);

        // Replaced, as by `mv`: a new inode.
        let tmp = scratch.path("ubw.tmp");
        fs::write(&tmp, "two!")?;
        fs::rename(&tmp, &path)?;
        assert_ne!(FileId::of(&path)?, rewritten);

        Ok(())
    }

    #[test]
    fn version_comes_from_the_binary() -> Result<()> {
        let scratch = Scratch::new("version")?;

        let exe = scratch.fake_ubw("ubw 9.9.9", "exit 0")?;
        assert_eq!(version_of(&exe)?, "9.9.9");

        let exe = scratch.fake_ubw("something else", "exit 0")?;
        assert!(version_of(&exe).is_err());

        assert!(version_of(&scratch.path("missing")).is_err());

        Ok(())
    }

    #[test]
    fn same_or_older_versions_are_not_handed_over_to() -> Result<()> {
        let scratch = Scratch::new("not-newer")?;

        let exe = scratch.fake_ubw(&format!("ubw {UBW_APP_VERSION}"), "exit 0")?;
        upgrade(&exe, &secrets()?, HAND_OVER_WAIT)?;
        assert!(!scratch.agent_ran());

        let exe = scratch.fake_ubw("ubw 0.0.1", "exit 0")?;
        upgrade(&exe, &secrets()?, HAND_OVER_WAIT)?;
        assert!(!scratch.agent_ran());

        // One we can't make sense of is no reason to restart either.
        let exe = scratch.fake_ubw("ubw 99.0.0-beta", "exit 0")?;
        upgrade(&exe, &secrets()?, HAND_OVER_WAIT)?;
        assert!(!scratch.agent_ran());

        Ok(())
    }

    #[test]
    fn newer_versions_are_handed_over_to() -> Result<()> {
        let scratch = Scratch::new("newer")?;

        // The real one never returns: it stops us first. One that does
        // return didn't replace us, so that's an error.
        let exe = scratch.fake_ubw("ubw 99.0.0", "exit 0")?;
        assert!(upgrade(&exe, &secrets()?, HAND_OVER_WAIT).is_err());
        assert!(scratch.handed_over()?.session().is_none());

        // Logged in, it gets the session, with what it takes to renew it.
        let secrets = secrets()?;
        secrets.log_in(&session(0)?)?;
        assert!(upgrade(&exe, &secrets, HAND_OVER_WAIT).is_err());

        let handed_over = scratch.handed_over()?;
        let session = handed_over.session().context("no session")?;
        assert_eq!(session.email, "joe@example.com");
        assert_eq!(session.auth.refresh_token.as_deref(), Some("refresh"));

        Ok(())
    }

    #[test]
    fn a_failed_hand_over_is_an_error() -> Result<()> {
        let scratch = Scratch::new("failed")?;
        let exe = scratch.fake_ubw("ubw 99.0.0", "exit 3")?;

        let err = upgrade(&exe, &secrets()?, HAND_OVER_WAIT).err().map(|e| format!("{e:#}"));
        assert!(err.is_some_and(|e| e.contains("failed to take over")));

        Ok(())
    }

    #[test]
    fn a_stuck_hand_over_is_killed() -> Result<()> {
        let scratch = Scratch::new("stuck")?;

        let exe = scratch.fake_ubw("ubw 99.0.0", "exec sleep 60")?;

        let start = Instant::now();
        let err = upgrade(&exe, &secrets()?, Duration::from_millis(500))
            .err()
            .map(|e| format!("{e:#}"));
        assert!(start.elapsed() < Duration::from_secs(10), "took {:?}", start.elapsed());
        assert!(scratch.agent_ran());
        assert!(err.is_some_and(|e| e.contains("killed")));

        Ok(())
    }
}
