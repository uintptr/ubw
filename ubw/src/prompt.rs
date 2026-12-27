//! A password prompt that goes away by itself once it isn't needed anymore.
//!
//! dialoguer's prompt blocks until Enter. This one looks the same, but reads
//! the terminal with a timeout, so it gets to check now and then whether the
//! password was given to another session in the meantime.

use std::{
    fs::{self, File},
    io::{self, IsTerminal},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::OpenOptionsExt,
    },
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use dialoguer::{
    console::Term,
    theme::{ColorfulTheme, Theme},
};
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, fcntl},
    libc,
    sys::{
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, raise, sigaction},
        termios::{LocalFlags, SetArg, SpecialCharacterIndices as Key, Termios, tcgetattr, tcsetattr},
    },
    unistd::{Pid, getpgrp, getpid, read, tcgetpgrp},
};
use zeroize::{Zeroize, Zeroizing};

use crate::common::prompt_lock_file;

/// How long the keyboard has to be quiet before we check whether the password
/// is still needed, in the terminal's unit: tenths of a second.
const IDLE_TENTHS: u8 = 5;

/// A read coming back empty before this didn't time out: the terminal is gone.
const IDLE_AT_LEAST: Duration = Duration::from_millis(250);

/// Room for any sensible password, so the buffer doesn't move while it grows
/// and leave copies behind.
const LINE_CAPACITY: usize = 256;

/// The last signal we got that ends or stops us, 0 for none.
static SIGNALLED: AtomicI32 = AtomicI32::new(0);

/// Whether we were stopped and resumed. On its own, since `kill` on a stopped
/// job sends a signal and resumes it, and the signal mustn't get lost.
static RESUMED: AtomicBool = AtomicBool::new(false);

extern "C" fn note_signal(signal: libc::c_int) {
    if signal == libc::SIGCONT {
        RESUMED.store(true, Ordering::SeqCst);
    } else {
        SIGNALLED.store(signal, Ordering::SeqCst);
    }
}

/// The last signal noted, once.
fn take_signal() -> Option<Signal> {
    Signal::try_from(SIGNALLED.swap(0, Ordering::SeqCst)).ok()
}

/// Signals noted rather than acted on, so the terminal can be put back first.
/// Everything goes back to what it was on drop.
struct CaughtSignals {
    previous: Vec<(Signal, SigAction)>,
}

impl CaughtSignals {
    const SIGNALS: [Signal; 6] = [
        Signal::SIGCONT,
        Signal::SIGHUP,
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGTERM,
        Signal::SIGTSTP,
    ];

    fn catch() -> Result<Self> {
        // Without SA_RESTART, a signal interrupts the read we're waiting in.
        let note = SigAction::new(SigHandler::Handler(note_signal), SaFlags::empty(), SigSet::empty());

        let mut caught = Self { previous: Vec::new() };

        for signal in Self::SIGNALS {
            // SAFETY: all the handler does is store to an atomic
            let previous = unsafe { sigaction(signal, &note) }.with_context(|| format!("Failed to catch {signal}"))?;

            let ignored = matches!(previous.handler(), SigHandler::SigIgn);
            caught.previous.push((signal, previous));

            // One that's ignored, such as SIGHUP under nohup, stays that way
            if ignored {
                caught.release_last();
            }
        }

        Ok(caught)
    }

    fn release_last(&mut self) -> bool {
        let Some((signal, previous)) = self.previous.pop() else {
            return false;
        };

        // SAFETY: this is what was there before us. It can't fail: the signal
        // is one we could catch.
        let _ = unsafe { sigaction(signal, &previous) };
        true
    }
}

impl Drop for CaughtSignals {
    fn drop(&mut self) {
        while self.release_last() {}

        // One that came in too late for us to notice still counts
        if let Some(signal) = take_signal() {
            let _ = raise(signal);
        }
    }
}

/// The terminal handing us every key as it's pressed, without echoing it. Put
/// back the way it was on drop, along with dropping what's typed but unread, so
/// that nothing of a password reaches the shell.
struct RawMode<'a> {
    tty: BorrowedFd<'a>,
    original: Termios,
    /// Caught for as long as the terminal isn't in its original state.
    signals: Option<CaughtSignals>,
}

impl<'a> RawMode<'a> {
    fn enter(tty: BorrowedFd<'a>) -> Result<Self> {
        let raw = Self {
            tty,
            original: tcgetattr(tty).context("Failed to read the terminal settings")?,
            signals: Some(CaughtSignals::catch()?),
        };
        raw.apply()?;
        Ok(raw)
    }

    /// In the background, this stops us until we're brought back.
    fn apply(&self) -> Result<()> {
        let mut settings = self.original.clone();

        //
        // Without ISIG, Ctrl-C and Ctrl-Z are keys like any other, which lets
        // us restore the terminal before they take effect.
        //
        settings
            .local_flags
            .remove(LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::ISIG);

        // Reads return as soon as there's a key, or empty after the timeout.
        for (key, value) in [(Key::VMIN, 0), (Key::VTIME, IDLE_TENTHS)] {
            if let Some(slot) = settings.control_chars.get_mut(key as usize) {
                *slot = value;
            }
        }

        loop {
            match tcsetattr(self.tty, SetArg::TCSAFLUSH, &settings) {
                // Resumed, but only to get a signal that we have yet to act on
                Err(Errno::EINTR) if SIGNALLED.load(Ordering::SeqCst) != 0 => return Ok(()),
                Err(Errno::EINTR) => {}
                res => return res.context("Failed to turn the terminal's echo off"),
            }
        }
    }

    fn restore(&self) {
        //
        // In the background the terminal is someone else's, and they already
        // set it up for themselves.
        //
        if tcgetpgrp(self.tty).is_ok_and(|foreground| foreground != getpgrp()) {
            return;
        }

        // Nothing to be done if it fails: the terminal is most likely gone.
        let _ = tcsetattr(self.tty, SetArg::TCSAFLUSH, &self.original);
    }

    /// Whether `byte` is what the terminal is set up to send for `key`. A key
    /// that's turned off is set to 0.
    fn is(&self, byte: u8, key: Key) -> bool {
        byte != 0 && self.original.control_chars.get(key as usize) == Some(&byte)
    }

    /// The signal `byte` normally sends.
    fn signal(&self, byte: u8) -> Option<Signal> {
        [
            (Key::VINTR, Signal::SIGINT),
            (Key::VQUIT, Signal::SIGQUIT),
            (Key::VSUSP, Signal::SIGTSTP),
        ]
        .into_iter()
        .find_map(|(key, signal)| self.is(byte, key).then_some(signal))
    }

    /// Put the terminal back, then let `signal` do to `target` what it does.
    /// Only returns once resumed, or if the signal is ignored.
    fn deliver(&mut self, signal: Signal, target: Pid) -> Result<()> {
        self.restore();
        self.signals = None;

        kill(target, signal).with_context(|| format!("Failed to send {signal}"))?;

        self.signals = Some(CaughtSignals::catch()?);
        self.apply()
    }
}

impl Drop for RawMode<'_> {
    fn drop(&mut self) {
        // The signals are let go after this, as the fields are dropped
        self.restore();
    }
}

/// Remove the last character, which can be several bytes long.
fn erase_char(line: &mut Vec<u8>) {
    while let Some(byte) = line.pop() {
        // 0b10xxxxxx continues a character, anything else starts one
        if byte & 0xc0 != 0x80 {
            break;
        }
    }
}

/// Remove the last word, along with the spaces after it.
fn erase_word(line: &mut Vec<u8>) {
    while line.last() == Some(&b' ') {
        line.pop();
    }
    while line.last().is_some_and(|byte| *byte != b' ') {
        line.pop();
    }
}

/// Read keys until Enter, or until `logged_in`, which returns `None`.
///
/// `logged_in` is only checked while nothing is typed, and on Enter. Giving up
/// in the middle of a password would send the rest of it to the shell.
fn read_line<D, L>(raw: &mut RawMode, draw: D, mut logged_in: L) -> Result<Option<Zeroizing<String>>>
where
    D: Fn() -> Result<()>,
    L: FnMut() -> bool,
{
    let mut line = Zeroizing::new(Vec::with_capacity(LINE_CAPACITY));
    let mut buf = Zeroizing::new([0u8; 1]);

    loop {
        //
        // Sent to us alone, unlike the ones from the keyboard
        //
        if let Some(signal) = take_signal() {
            line.zeroize();
            raw.deliver(signal, getpid())?;
            draw()?;
        }

        //
        // Whoever had the terminal while we were stopped changed its settings
        //
        if RESUMED.swap(false, Ordering::SeqCst) {
            line.zeroize();
            raw.apply()?;
            draw()?;
        }

        let start = Instant::now();

        match read(raw.tty, buf.as_mut_slice()) {
            Ok(0) if start.elapsed() < IDLE_AT_LEAST => bail!("the terminal is gone"),
            Ok(0) => {
                if line.is_empty() && logged_in() {
                    return Ok(None);
                }
                continue;
            }
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e).context("Failed to read from the terminal"),
        }

        let [byte] = *buf;

        match byte {
            b'\n' | b'\r' => {
                if logged_in() {
                    return Ok(None);
                }
                if !line.is_empty() {
                    let line = std::str::from_utf8(&line).context("The password isn't valid UTF-8")?;
                    return Ok(Some(Zeroizing::new(line.to_string())));
                }
            }
            _ if let Some(signal) = raw.signal(byte) => {
                //
                // The terminal would have sent it to everything in the
                // foreground, such as a script we're run from
                //
                line.zeroize();
                raw.deliver(signal, Pid::from_raw(0))?;
                draw()?;
            }
            // Terminals disagree on which of the two Backspace sends
            8 | 127 => erase_char(&mut line),
            _ if raw.is(byte, Key::VERASE) => erase_char(&mut line),
            _ if raw.is(byte, Key::VWERASE) => erase_word(&mut line),
            _ if raw.is(byte, Key::VKILL) => line.zeroize(),
            _ if raw.is(byte, Key::VEOF) => {}
            _ => line.push(byte),
        }
    }
}

////////////////////////////////////////////////////////////////////////////////
// PUBLIC
////////////////////////////////////////////////////////////////////////////////

/// Our turn to ask on this terminal.
///
/// Several of us can be at it at once, as in `ubw ciphers | grep "$(ubw logins)"`,
/// and they'd each get some of the keys. Only a process in the foreground group
/// can read from a terminal, so that's who has to take turns: those in the same
/// process group. One that's stopped with Ctrl-Z is in another, and in no one's
/// way.
pub struct PromptLock {
    file: File,
}

impl PromptLock {
    pub fn open() -> Result<Self> {
        let path = prompt_lock_file()?;

        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
        }

        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("Failed to open {}", path.display()))?;

        Ok(Self { file })
    }

    /// Take the lock if it's free. It's ours until this is dropped, or the
    /// process ends.
    pub fn try_lock(&self) -> Result<bool> {
        //
        // Every process group has a byte of the file for itself. There's
        // nothing there, but that's no obstacle to locking it.
        //
        // The constants' types differ between platforms, their values all fit.
        //
        #[allow(clippy::cast_possible_truncation, clippy::unnecessary_cast)]
        let byte = libc::flock {
            l_type: libc::F_WRLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: getpgrp().as_raw().into(),
            l_len: 1,
            l_pid: 0,
        };

        match fcntl(&self.file, FcntlArg::F_SETLK(&byte)) {
            Ok(_) => Ok(true),
            Err(Errno::EAGAIN | Errno::EACCES) => Ok(false),
            Err(e) => Err(e).context("Failed to lock the prompt"),
        }
    }
}

/// Ask for the password of `account`, for as long as `logged_in` is false.
///
/// Returns `None` once it's true: the password isn't needed anymore. Hold a
/// [`PromptLock`] to be the only one asking.
pub fn ask_password<L>(account: &str, logged_in: L) -> Result<Option<Zeroizing<String>>>
where
    L: FnMut() -> bool,
{
    let term = Term::stderr();

    if !term.is_term() {
        bail!("not a terminal");
    }

    let theme = ColorfulTheme::default();

    let draw = || -> Result<()> {
        let mut prompt = String::new();
        theme.format_password_prompt(&mut prompt, account)?;
        term.clear_line()?;
        term.write_str(&prompt)?;
        Ok(())
    };

    //
    // The password can still be typed with something else on stdin
    //
    let stdin = io::stdin();
    let opened;

    let tty = if stdin.is_terminal() {
        stdin.as_fd()
    } else {
        opened = File::open("/dev/tty").context("Failed to open /dev/tty")?;
        opened.as_fd()
    };

    let mut raw = RawMode::enter(tty)?;
    draw()?;
    let password = read_line(&mut raw, draw, logged_in);
    drop(raw);

    term.clear_line()?;
    let password = password?;

    let mut outcome = String::new();
    match &password {
        Some(_) => theme.format_password_prompt_selection(&mut outcome, account)?,
        None => theme.format_input_prompt_selection(&mut outcome, account, "logged in from another session")?,
    }
    term.write_line(&outcome)?;

    Ok(password)
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        os::fd::OwnedFd,
        sync::{Mutex, MutexGuard, PoisonError},
    };

    use nix::pty::openpty;

    use super::*;

    /// Signals are caught for the whole process, so the tests take turns.
    static TURN: Mutex<()> = Mutex::new(());

    /// A terminal of our own. What's written to the first end is typed on the second.
    fn terminal() -> Result<(File, OwnedFd, MutexGuard<'static, ()>)> {
        // A test that failed holding it is no reason for the others to fail
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let pty = openpty(None, None)?;
        Ok((File::from(pty.master), pty.slave, turn))
    }

    /// What the prompt makes of `keys` when nobody else logs in.
    fn typed(keys: &[u8]) -> Result<Option<String>> {
        let (mut keyboard, tty, _turn) = terminal()?;
        let mut raw = RawMode::enter(tty.as_fd())?;
        keyboard.write_all(keys)?;

        let line = read_line(&mut raw, || Ok(()), || false)?;
        Ok(line.map(|line| line.to_string()))
    }

    #[test]
    fn a_line_is_read_up_to_enter() -> Result<()> {
        assert_eq!(typed(b"hunter2\n")?.as_deref(), Some("hunter2"));
        assert_eq!(typed(b"hunter2\r")?.as_deref(), Some("hunter2"));
        assert_eq!(typed(b"one\ntwo\n")?.as_deref(), Some("one"));
        assert_eq!(
            typed("p\u{e4}ss w\u{f6}rd\n".as_bytes())?.as_deref(),
            Some("p\u{e4}ss w\u{f6}rd")
        );

        // Enter on its own submits nothing, and neither does Ctrl-D
        assert_eq!(typed(b"\n\nhunter2\n")?.as_deref(), Some("hunter2"));
        assert_eq!(typed(b"\x04hunter2\x04\n")?.as_deref(), Some("hunter2"));

        Ok(())
    }

    #[test]
    fn editing_keys_work() -> Result<()> {
        // Backspace, either kind, and past the start
        assert_eq!(typed(b"hunter3\x7f2\n")?.as_deref(), Some("hunter2"));
        assert_eq!(typed(b"hunter3\x082\n")?.as_deref(), Some("hunter2"));
        assert_eq!(typed(b"a\x7f\x7f\x7fb\n")?.as_deref(), Some("b"));

        // A whole character goes, however many bytes it takes
        assert_eq!(typed("a\u{e4}\u{1f511}\x7f\x7fb\n".as_bytes())?.as_deref(), Some("ab"));

        // Ctrl-U and Ctrl-W
        assert_eq!(typed(b"wrong one\x15right\n")?.as_deref(), Some("right"));
        assert_eq!(typed(b"correct house \x17horse\n")?.as_deref(), Some("correct horse"));

        Ok(())
    }

    #[test]
    fn a_login_elsewhere_ends_an_untouched_prompt() -> Result<()> {
        let (_keyboard, tty, _turn) = terminal()?;
        let mut raw = RawMode::enter(tty.as_fd())?;

        // Logged in by the second look
        let mut looks = 0u8;
        let line = read_line(
            &mut raw,
            || Ok(()),
            || {
                looks = looks.saturating_add(1);
                looks == 2
            },
        )?;

        assert!(line.is_none());
        assert_eq!(looks, 2);

        Ok(())
    }

    #[test]
    fn a_login_elsewhere_waits_for_enter_once_typing() -> Result<()> {
        let (mut keyboard, tty, _turn) = terminal()?;
        let mut raw = RawMode::enter(tty.as_fd())?;
        keyboard.write_all(b"hunt")?;

        let pause = Duration::from_millis(1200);
        let start = Instant::now();

        let typist = std::thread::spawn(move || -> io::Result<File> {
            std::thread::sleep(pause);
            keyboard.write_all(b"er2\n")?;
            Ok(keyboard)
        });

        // Already logged in, but we're in the middle of a password
        let line = read_line(&mut raw, || Ok(()), || true)?;
        assert!(line.is_none());
        assert!(start.elapsed() >= pause, "gave up after {:?}", start.elapsed());

        assert!(typist.join().is_ok_and(|keyboard| keyboard.is_ok()));

        Ok(())
    }

    #[test]
    fn the_terminal_is_put_back() -> Result<()> {
        let (_keyboard, tty, _turn) = terminal()?;

        // What we change, and no more: the system doesn't fill in all of
        // `control_chars`, so the rest of it can be anything.
        let settings = || -> Result<(LocalFlags, Vec<Option<u8>>)> {
            let now = tcgetattr(&tty)?;
            let flags = now.local_flags & (LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::ISIG);
            let keys = [Key::VMIN, Key::VTIME, Key::VINTR, Key::VEOF];

            Ok((
                flags,
                keys.map(|key| now.control_chars.get(key as usize).copied()).to_vec(),
            ))
        };

        let before = settings()?;
        assert!(before.0.contains(LocalFlags::ECHO));

        let raw = RawMode::enter(tty.as_fd())?;
        assert!(settings()?.0.is_empty());
        drop(raw);

        assert_eq!(settings()?, before);

        Ok(())
    }

    #[test]
    fn echo_is_off_again_once_resumed() -> Result<()> {
        let (_keyboard, tty, _turn) = terminal()?;
        let before = tcgetattr(&tty)?;
        let mut raw = RawMode::enter(tty.as_fd())?;

        // The shell takes the terminal back while we're stopped
        tcsetattr(&tty, SetArg::TCSANOW, &before)?;
        raise(Signal::SIGCONT)?;

        let echoes = || tcgetattr(&tty).is_ok_and(|now| now.local_flags.contains(LocalFlags::ECHO));
        assert!(echoes());

        assert!(read_line(&mut raw, || Ok(()), || !echoes())?.is_none());
        assert!(!echoes());

        Ok(())
    }

    #[test]
    fn signals_are_let_go_of() -> Result<()> {
        let (_keyboard, tty, _turn) = terminal()?;

        // Whether SIGTERM has a handler, by catching it and letting go
        let handled = || -> Result<bool> {
            let caught = CaughtSignals::catch()?;
            let term = caught.previous.iter().find(|(signal, _)| *signal == Signal::SIGTERM);
            let (_, previous) = term.context("SIGTERM isn't caught")?;
            Ok(matches!(previous.handler(), SigHandler::Handler(_)))
        };

        assert!(!handled()?);
        let raw = RawMode::enter(tty.as_fd())?;
        assert!(handled()?);
        drop(raw);
        assert!(!handled()?);

        Ok(())
    }

    #[test]
    fn a_terminal_that_went_away_is_an_error() -> Result<()> {
        let (keyboard, tty, _turn) = terminal()?;
        let mut raw = RawMode::enter(tty.as_fd())?;
        drop(keyboard);

        assert!(read_line(&mut raw, || Ok(()), || false).is_err());

        Ok(())
    }
}
