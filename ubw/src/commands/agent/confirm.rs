//! Asking the user before an SSH key signs something.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::ffi::OsStringExt,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use log::warn;

const TITLE: &str = "ubw";

/// How long a prompt waits for an answer. A server gives up on a login after
/// two minutes, by default.
const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// How long after that a prompt that's still there gets killed.
const KILL_AFTER: Duration = Duration::from_secs(5);

/// The variables that say where the user's desktop is.
const DESKTOP: [&str; 5] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Where to ask, as environment variables.
pub struct Display(Vec<(&'static str, OsString)>);

impl Display {
    /// None without a display among the variables.
    fn new(variable: impl Fn(&str) -> Option<OsString>) -> Option<Self> {
        let found: Vec<_> = DESKTOP
            .into_iter()
            .filter_map(|name| Some((name, variable(name).filter(|value| !value.is_empty())?)))
            .collect();

        found
            .iter()
            .any(|(name, _)| ["DISPLAY", "WAYLAND_DISPLAY"].contains(name))
            .then_some(Self(found))
    }

    fn from_environ(environ: &[u8]) -> Option<Self> {
        Self::new(|name| {
            environ.split(|byte| *byte == 0).find_map(|variable| {
                let value = variable.strip_prefix(name.as_bytes())?.strip_prefix(b"=")?;
                Some(OsString::from_vec(value.to_vec()))
            })
        })
    }

    /// The display to ask about what process `pid` wants: its own, or else the
    /// one we were started on.
    ///
    /// Ours is that of whichever command needed an agent first, if it had one at
    /// all. The user may well have logged in to another since.
    pub fn for_process(pid: Option<i32>) -> Option<Self> {
        pid.and_then(|pid| fs::read(format!("/proc/{pid}/environ")).ok())
            .and_then(|environ| Self::from_environ(&environ))
            .or_else(|| Self::new(|name| env::var_os(name)))
    }
}

/// Kill `child` if `run` doesn't return in time, which then sees its end.
fn with_deadline<T>(mut child: Child, run: impl FnOnce(&mut Child) -> Result<T>) -> Result<T> {
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
    let (done, waiting) = mpsc::channel::<()>();

    let watchdog = thread::Builder::new()
        .name("prompt-watchdog".into())
        .spawn(move || {
            let deadline = ANSWER_WAIT.saturating_add(KILL_AFTER);

            if waiting.recv_timeout(deadline) == Err(RecvTimeoutError::Timeout)
                && let Err(e) = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL)
            {
                warn!("Unable to kill the prompt ({e})");
            }
        })
        .context("Failed to spawn the prompt watchdog thread")?;

    let ret = run(&mut child);

    // Before reaping the child, after which its pid can be another process's
    drop(done);
    let _ = watchdog.join();

    let _ = child.kill();
    let _ = child.wait();

    ret
}

/// Text as an argument of a pinentry command, which is a single line.
fn pinentry_escape(text: &str) -> String {
    text.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A")
}

/// The answer to a pinentry command: whether it's OK.
fn pinentry_answer(output: &mut impl BufRead) -> Result<bool> {
    loop {
        let mut line = String::new();

        if output.read_line(&mut line).context("Failed to read from pinentry")? == 0 {
            bail!("pinentry ended without an answer");
        }

        match line.split_whitespace().next() {
            Some("OK") => return Ok(true),
            Some("ERR") => return Ok(false),
            // Comments and status lines
            _ => {}
        }
    }
}

/// Ask with pinentry, the prompt that `gpg` uses.
fn ask_pinentry(text: &str, display: Option<Display>) -> Result<bool> {
    let display = display.context("there's no display to ask on, neither ssh nor the agent was started with one")?;

    let mut command = Command::new("pinentry");
    for name in DESKTOP {
        command.env_remove(name);
    }

    let child = command
        .envs(display.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("Failed to run pinentry, is it installed?")?;

    with_deadline(child, |child| {
        let mut input = child.stdin.take().context("pinentry has no input")?;
        let mut output = BufReader::new(child.stdout.take().context("pinentry has no output")?);

        // It says hello first
        pinentry_answer(&mut output)?;

        for (command, needed) in [
            (format!("SETTIMEOUT {}", ANSWER_WAIT.as_secs()), false),
            (format!("SETTITLE {TITLE}"), false),
            ("SETOK Allow".to_string(), false),
            ("SETCANCEL Deny".to_string(), false),
            (format!("SETDESC {}", pinentry_escape(text)), true),
        ] {
            writeln!(input, "{command}").context("Failed to write to pinentry")?;

            if !pinentry_answer(&mut output)? && needed {
                bail!("pinentry refused the question");
            }
        }

        writeln!(input, "CONFIRM").context("Failed to write to pinentry")?;
        pinentry_answer(&mut output)
    })
}

/// Ask with a macOS dialog.
fn ask_osascript(text: &str) -> Result<bool> {
    // The text is an argument, so nothing in it is taken for script
    let script = format!(
        "on run argv\n\
         display dialog (item 1 of argv) with title \"{TITLE}\" buttons {{\"Deny\", \"Allow\"}} \
         default button \"Deny\" with icon caution giving up after {}\n\
         return button returned of result\n\
         end run",
        ANSWER_WAIT.as_secs()
    );

    let child = Command::new("/usr/bin/osascript")
        .args(["-e", &script, text])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("Failed to run osascript")?;

    with_deadline(child, |child| {
        let mut answer = String::new();

        BufReader::new(child.stdout.take().context("osascript has no output")?)
            .read_line(&mut answer)
            .context("Failed to read from osascript")?;

        // Nothing at all if it gave up
        Ok(answer.trim() == "Allow")
    })
}

/// Ask the user a yes or no question, about what process `pid` wants. Not
/// answering is a no.
pub fn ask(text: &str, pid: Option<i32>) -> Result<bool> {
    if cfg!(target_os = "macos") {
        ask_osascript(text)
    } else {
        ask_pinentry(text, Display::for_process(pid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cant_add_pinentry_commands() {
        assert_eq!(pinentry_escape("100% mine\r\nCONFIRM"), "100%25 mine%0D%0ACONFIRM");
    }

    #[test]
    fn the_display_comes_from_the_environment() {
        let display = |environ: &[u8]| Display::from_environ(environ).map(|display| display.0);

        assert_eq!(
            display(b"HOME=/home/u\0DISPLAY=:1\0NOT_DISPLAY=:2\0XAUTHORITY=/run/x=y\0"),
            Some(vec![("DISPLAY", ":1".into()), ("XAUTHORITY", "/run/x=y".into())])
        );
        assert_eq!(
            display(b"WAYLAND_DISPLAY=wayland-0\0"),
            Some(vec![("WAYLAND_DISPLAY", "wayland-0".into())])
        );

        // Logged in on a terminal
        assert_eq!(display(b"DISPLAY=\0XDG_RUNTIME_DIR=/run/user/1000\0"), None);
        assert_eq!(display(b""), None);
    }

    #[test]
    fn only_ok_is_a_yes() -> Result<()> {
        assert!(pinentry_answer(&mut "# hello\nS STATUS\nOK\n".as_bytes())?);
        assert!(!pinentry_answer(
            &mut "ERR 83886179 Operation cancelled <Pinentry>\n".as_bytes()
        )?);
        assert!(pinentry_answer(&mut "".as_bytes()).is_err());

        Ok(())
    }
}
