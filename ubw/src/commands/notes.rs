//! Secure notes, as a place for other programs to keep their secrets.

use std::io::{IsTerminal, Read, Write, stdin, stdout};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use log::error;
use ubitwarden::{
    api::BwApi,
    api_types::{BwCipher, BwNewCipher},
    item::BwField,
    session::BwSession,
};
use zeroize::Zeroizing;

use crate::{
    commands::vault::{open_vault, open_vault_to_store},
    common::{display_name, read_field},
};

/// More than any server is likely to take, so that it's the one to refuse a note
/// for its size: how much it takes depends on its settings. The buffer is this
/// big from the start, as moving while it grows would leave copies behind.
const NOTE_CAPACITY: usize = 1024 * 1024;

/// A terminal drops what a line has past its limit without a word: 4095 bytes on
/// Linux, 1023 on macOS. Somewhat less, as some of what was left could have been
/// erased since.
const TYPED_LINE_MAX: usize = if cfg!(target_os = "macos") { 1000 } else { 4000 };

/// Ends the first part of names like `fit/repository`.
const SEPARATOR: char = '/';

#[derive(Args)]
pub struct NotesArgs {
    #[command(subcommand)]
    pub command: Option<NotesCommand>,
}

#[derive(Subcommand)]
pub enum NotesCommand {
    /// List the names of the secure notes in the vault (the default)
    List,
    /// Print the text of a secure note, exactly as it's stored
    Show(NameArgs),
    /// Store what's on stdin as a new secure note
    Create(NewNameArgs),
}

#[derive(Args)]
pub struct NameArgs {
    /// Name of the note. Ending in '/', all notes whose name starts with it, if
    /// there are any, each ending with a newline
    pub name: String,
}

#[derive(Args)]
pub struct NewNameArgs {
    /// Name of the new note, which no other has, unless it's archived
    pub name: String,
}

/// Whether it stands for all the notes whose name starts with it.
fn is_prefix(wanted: &str) -> bool {
    wanted.ends_with(SEPARATOR)
}

fn is_named(name: &str, wanted: &str) -> bool {
    if is_prefix(wanted) {
        name.starts_with(wanted)
    } else {
        name == wanted
    }
}

/// The notes in use. Archived ones aren't: that's how to retire one without
/// deleting it, and its name is free again.
fn current_notes(session: &BwSession, api: &BwApi) -> Result<Vec<BwCipher>> {
    let mut notes = api.notes(&session.auth)?;
    notes.retain(|n| !n.archived());

    Ok(notes)
}

/// The notes with this name, or whose name starts with it, in order of name.
///
/// Those of an organization can't be read. Another one that can't be is logged,
/// and shouldn't cost us the rest.
fn find<'a>(session: &BwSession, notes: &'a [BwCipher], wanted: &str) -> Vec<&'a BwCipher> {
    let mut found = Vec::new();

    for note in notes.iter().filter(|n| n.organization_id.is_none()) {
        match read_field(session, note, BwField::Name) {
            Ok(Some(name)) if is_named(&name, wanted) => found.push((name.to_string(), note)),
            Ok(_) => {}
            Err(e) => error!("{e:#}"),
        }
    }

    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    found.into_iter().map(|(_, note)| note).collect()
}

fn list_notes() -> Result<()> {
    let (session, api) = open_vault()?;

    for note in &current_notes(&session, &api)? {
        println!("{}", *display_name(&session, note));
    }

    Ok(())
}

/// A full name has to stand for one note. We don't let two have the same, but
/// the web vault does.
fn check_found(name: &str, ids: &[&str]) -> Result<()> {
    if is_prefix(name) {
        return Ok(());
    }

    match ids {
        [] => bail!("There's no note named '{name}'"),
        [_] => Ok(()),
        _ => bail!(
            "There are {} notes named '{name}', rename or archive all but one: {}",
            ids.len(),
            ids.join(", ")
        ),
    }
}

/// A single note as it is, since a newline too many makes it another secret. Of
/// several, each has to end its last line to keep it apart from the next.
fn write_notes<W: Write>(mut out: W, name: &str, texts: &[Zeroizing<String>]) -> Result<()> {
    for text in texts {
        // can't safely use the println! macro
        out.write_all(text.as_bytes())?;

        if is_prefix(name) && !text.ends_with('\n') {
            out.write_all(b"\n")?;
        }
    }

    out.flush()?;
    Ok(())
}

fn show_notes(name: &str) -> Result<()> {
    let (session, api) = open_vault()?;

    let notes = current_notes(&session, &api)?;
    let found = find(&session, &notes, name);

    let ids: Vec<_> = found.iter().map(|n| n.id.as_str()).collect();
    check_found(name, &ids)?;

    // All of them before the first is printed, rather than failing half way
    let texts = found
        .into_iter()
        .filter_map(|note| read_field(&session, note, BwField::Notes).transpose())
        .collect::<Result<Vec<_>>>()?;

    write_notes(stdout(), name, &texts)
}

/// Whether the terminal may have dropped the end of a line.
fn may_be_cut(typed: &str) -> bool {
    typed.split('\n').any(|line| line.len() >= TYPED_LINE_MAX)
}

fn read_stdin() -> Result<Zeroizing<String>> {
    let stdin = stdin();
    let is_typed = stdin.is_terminal();

    if is_typed {
        eprintln!("Type the note, and Ctrl-D at the end:");
    }

    let mut text = Zeroizing::new(String::with_capacity(NOTE_CAPACITY));

    // Reading up to the limit means there may be more
    let limit = u64::try_from(NOTE_CAPACITY)?;
    stdin
        .lock()
        .take(limit)
        .read_to_string(&mut text)
        .context("Failed to read the note from stdin")?;

    if text.len() == NOTE_CAPACITY {
        bail!("The note is too long");
    }

    if text.trim().is_empty() {
        bail!("There's nothing on stdin to store");
    }

    // Reading it back wouldn't tell: we'd compare it with what we got
    if is_typed && may_be_cut(&text) {
        bail!("A line is so long that the terminal may have cut it, redirect a file to stdin instead");
    }

    Ok(text)
}

/// Read a new note back, so one the server didn't store intact shows up now
/// rather than when it's needed.
fn check_stored(session: &BwSession, api: &BwApi, id: &str, name: &str, text: &str) -> Result<()> {
    let cipher = api.cipher(&session.auth, id)?;

    let same = |field, expected: &str| -> Result<bool> {
        Ok(read_field(session, &cipher, field)?.is_some_and(|value| *value == expected))
    };

    if !same(BwField::Name, name)? || !same(BwField::Notes, text)? {
        bail!("it doesn't hold what we sent");
    }

    Ok(())
}

fn create_note(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.ends_with(SEPARATOR) {
        bail!("'{name}' can't be the name of a note");
    }

    // Before logging in, so there's no password prompt for nothing
    let text = read_stdin()?;

    let (session, api, account) = open_vault_to_store()?;

    // With two, there would be no telling which one is meant
    if !find(&session, &current_notes(&session, &api)?, name).is_empty() {
        bail!("There's already a note named '{name}'");
    }

    let cipher = BwNewCipher::note(&session, &account.id, name, &text)?;

    let id = api
        .create_cipher(&session.auth, &cipher)
        .context("Failed to store the note in the vault")?;

    check_stored(&session, &api, &id, name, &text)
        .with_context(|| format!("Stored the note as item {id}, but reading it back failed"))?;

    eprintln!("Stored '{name}' as item {id}");

    Ok(())
}

pub fn command_notes(args: &NotesArgs) -> Result<()> {
    match &args.command {
        None | Some(NotesCommand::List) => list_notes(),
        Some(NotesCommand::Show(show)) => show_notes(&show.name),
        Some(NotesCommand::Create(create)) => create_note(&create.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_ending_in_a_slash_stands_for_all_under_it() {
        for (name, wanted, matches) in [
            ("fit/cv", "fit/cv", true),
            ("fit/cv", "fit/", true),
            ("fit/cv", "fit", false),
            ("fit/cv-2", "fit/cv", false),
            ("fitness/cv", "fit/", false),
            ("fit", "fit/", false),
        ] {
            assert_eq!(is_named(name, wanted), matches, "{name}, {wanted}");
        }
    }

    #[test]
    fn a_full_name_stands_for_one_note() {
        assert!(check_found("fit/cv", &["id-1"]).is_ok());
        assert!(check_found("fit/cv", &[]).is_err());

        let error = check_found("fit/cv", &["id-1", "id-2"]).err().map(|e| e.to_string());
        assert!(error.is_some_and(|e| e.contains("id-1") && e.contains("id-2")));

        for ids in [&[][..], &["id-1"], &["id-1", "id-2"]] {
            assert!(check_found("fit/", ids).is_ok());
        }
    }

    #[test]
    fn only_several_notes_get_their_last_line_ended() -> Result<()> {
        for (name, texts, expected) in [
            ("fit/cv", &["no newline"][..], "no newline"),
            ("fit/cv", &["a newline\n"], "a newline\n"),
            ("fit/cv", &[], ""),
            ("fit/", &["one", "two\n", "three"], "one\ntwo\nthree\n"),
            ("fit/", &["one"], "one\n"),
            ("fit/", &[], ""),
        ] {
            let texts: Vec<_> = texts.iter().map(|t| Zeroizing::new((*t).to_string())).collect();

            let mut out = Vec::new();
            write_notes(&mut out, name, &texts)?;

            assert_eq!(String::from_utf8(out)?, expected, "{name}");
        }

        Ok(())
    }

    #[test]
    fn a_long_typed_line_may_be_cut() {
        let long = "x".repeat(TYPED_LINE_MAX);
        let short = "x".repeat(TYPED_LINE_MAX - 1);

        assert!(may_be_cut(&long));
        assert!(may_be_cut(&format!("first\n{long}\nlast\n")));
        assert!(!may_be_cut(&format!("{short}\n{short}\n{short}")));
    }
}
