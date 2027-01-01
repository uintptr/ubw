//! Secure notes, as a place for other programs to keep their secrets.
//!
//! A note goes by its full name, which is like a path: `fit/repository` is the
//! note `repository` in the folder `fit`. One in no folder just has its own name.

use std::io::{IsTerminal, Read, Write, stdin, stdout};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use log::error;
use ubitwarden::{
    api::BwApi,
    api_types::{BwCipher, BwFolder, BwNewCipher, BwNewFolder},
    item::BwField,
    session::BwSession,
};
use zeroize::Zeroizing;

use crate::{
    commands::vault::{open_vault, open_vault_to_store},
    common::{UNREADABLE, display_name, read_field},
};

/// More than any server is likely to take, so that it's the one to refuse a note
/// for its size: how much it takes depends on its settings. The buffer is this
/// big from the start, as moving while it grows would leave copies behind.
const NOTE_CAPACITY: usize = 1024 * 1024;

/// A terminal drops what a line has past its limit without a word: 4095 bytes on
/// Linux, 1023 on macOS. Somewhat less, as some of what was left could have been
/// erased since.
const TYPED_LINE_MAX: usize = if cfg!(target_os = "macos") { 1000 } else { 4000 };

/// Between the folder and a note's own name. Folders can have some in their name
/// as well: that's how the Bitwarden clients nest them.
const SEPARATOR: char = '/';

#[derive(Args)]
pub struct NotesArgs {
    #[command(subcommand)]
    pub command: Option<NotesCommand>,
}

#[derive(Subcommand)]
pub enum NotesCommand {
    /// List the names of the secure notes in the vault, as folder/name (the
    /// default)
    List,
    /// Print the text of a secure note, exactly as it's stored
    Show(NameArgs),
    /// Store what's on stdin as a new secure note, in the folder its name starts
    /// with
    Create(NewNameArgs),
}

#[derive(Args)]
pub struct NameArgs {
    /// Name of the note, as folder/name. Ending in '/', all notes under that
    /// folder, if there are any, each ending with a newline
    pub name: String,
}

#[derive(Args)]
pub struct NewNameArgs {
    /// Name of the new note, which no other has, unless it's archived. What's
    /// before the last '/' is the folder, created if it's missing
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

/// The folder and the own name of a new note.
fn split_name(name: &str) -> Result<(Option<&str>, &str)> {
    if name.split(SEPARATOR).any(|part| part.trim().is_empty()) {
        bail!("'{name}' can't be the name of a note: it's empty, or a part of it is");
    }

    Ok(match name.rsplit_once(SEPARATOR) {
        Some((folder, own)) => (Some(folder), own),
        None => (None, name),
    })
}

struct Folder {
    id: String,
    name: Zeroizing<String>,
}

/// The folders whose name we can read. Another one is logged, and only costs us
/// the notes in there.
fn read_folders(session: &BwSession, folders: Vec<BwFolder>) -> Vec<Folder> {
    let mut read = Vec::new();

    for folder in folders {
        match session.folder_name(&folder) {
            Ok(name) => read.push(Folder { id: folder.id, name }),
            Err(e) => error!("could not decrypt the name of folder {}: {e}", folder.id),
        }
    }

    read
}

/// What the vault has for us.
struct Notes {
    /// The ones in use. Archived ones aren't: that's how to retire one without
    /// deleting it, and its name is free again.
    notes: Vec<BwCipher>,
    folders: Vec<Folder>,
}

impl Notes {
    fn load(session: &BwSession, api: &BwApi) -> Result<Self> {
        let mut notes = api.notes(&session.auth)?;
        notes.retain(|n| !n.archived());

        // After the notes, so the folder of each is there, even if another
        // program is just creating some
        let folders = read_folders(session, api.folders(&session.auth)?);

        Ok(Self { notes, folders })
    }

    /// A note's full name, from its own. None if we can't read its folder's.
    fn full_name(&self, note: &BwCipher, own_name: &str) -> Option<Zeroizing<String>> {
        let Some(id) = &note.folder_id else {
            return Some(Zeroizing::new(own_name.to_string()));
        };

        let folder = self.folders.iter().find(|f| f.id == *id)?;

        Some(Zeroizing::new(format!("{}{SEPARATOR}{own_name}", *folder.name)))
    }

    /// The notes with this full name, or whose full name starts with it, in order
    /// of name.
    ///
    /// Those of an organization can't be read. Another one that can't be is logged,
    /// and shouldn't cost us the rest.
    fn find(&self, session: &BwSession, wanted: &str) -> Vec<&BwCipher> {
        let mut found = Vec::new();

        for note in self.notes.iter().filter(|n| n.organization_id.is_none()) {
            let own_name = read_field(session, note, BwField::Name).unwrap_or_else(|e| {
                error!("{e:#}");
                None
            });

            if let Some(name) = own_name.and_then(|own_name| self.full_name(note, &own_name))
                && is_named(&name, wanted)
            {
                found.push((name, note));
            }
        }

        found.sort_by(|(a, _), (b, _)| a.cmp(b));
        found.into_iter().map(|(_, note)| note).collect()
    }

    /// The folder with this name. The web vault can make several, and then any
    /// will do, as long as it's the same each time.
    fn folder_id(&self, name: &str) -> Option<&str> {
        self.folders.iter().find(|f| *f.name == name).map(|f| f.id.as_str())
    }
}

fn list_notes() -> Result<()> {
    let (session, api) = open_vault()?;

    let notes = Notes::load(&session, &api)?;

    for note in &notes.notes {
        let own_name = display_name(&session, note);

        match notes.full_name(note, &own_name) {
            Some(name) => println!("{}", *name),
            None => println!("{UNREADABLE}{SEPARATOR}{}", *own_name),
        }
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

    let notes = Notes::load(&session, &api)?;
    let found = notes.find(&session, name);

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
fn check_stored(
    session: &BwSession,
    api: &BwApi,
    id: &str,
    folder_id: Option<&str>,
    own_name: &str,
    text: &str,
) -> Result<()> {
    let cipher = api.cipher(&session.auth, id)?;

    let same = |field, expected: &str| -> Result<bool> {
        Ok(read_field(session, &cipher, field)?.is_some_and(|value| *value == expected))
    };

    if !same(BwField::Name, own_name)? || !same(BwField::Notes, text)? {
        bail!("it doesn't hold what we sent");
    }

    if cipher.folder_id.as_deref() != folder_id {
        bail!("it isn't in the folder we put it in");
    }

    Ok(())
}

fn create_folder(session: &BwSession, api: &BwApi, name: &str) -> Result<String> {
    let id = api
        .create_folder(&session.auth, &BwNewFolder::new(session, name)?)
        .with_context(|| format!("Failed to create the folder '{name}'"))?;

    eprintln!("Created the folder '{name}'");

    Ok(id)
}

fn create_note(name: &str) -> Result<()> {
    let (folder, own_name) = split_name(name)?;

    // Before logging in, so there's no password prompt for nothing
    let text = read_stdin()?;

    let (session, api, account) = open_vault_to_store()?;

    let notes = Notes::load(&session, &api)?;

    // With two, there would be no telling which one is meant. Before creating
    // the folder, which would be left empty.
    if !notes.find(&session, name).is_empty() {
        bail!("There's already a note named '{name}'");
    }

    let cipher = BwNewCipher::note(&session, &account.id, own_name, &text)?;

    let mut failure = "Failed to store the note in the vault".to_string();

    let mut folder_id = folder.and_then(|f| notes.folder_id(f)).map(str::to_string);

    if let Some(folder) = folder
        && folder_id.is_none()
    {
        folder_id = Some(create_folder(&session, &api, folder)?);

        // Not deleted: another program could have put a note in there by then,
        // and that one would lose its full name
        failure = format!("{failure}, but its new folder '{folder}' is still there");
    }

    let id = api
        .create_cipher(&session.auth, &cipher.in_folder(folder_id.clone()))
        .context(failure)?;

    check_stored(&session, &api, &id, folder_id.as_deref(), own_name, &text)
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
    use std::str::FromStr;

    use serde_json::{Value, json};

    use super::*;

    fn session() -> Result<BwSession> {
        let data = json!({
            "expiry_ts": 0,
            "email": "user@example.com",
            "server_url": "https://bw.example.com",
            "auth": ubitwarden::api_types::BwAuth::default(),
            "key": format!("{}==", "A".repeat(86)),
        });

        Ok(BwSession::from_str(&data.to_string())?)
    }

    /// What the server returns for what we sent it, with the id it gave it.
    fn stored(id: &str, sent: impl serde::Serialize) -> Result<Value> {
        let mut json = serde_json::to_value(sent)?;
        json.as_object_mut().context("not an object")?.insert("id".into(), id.into());

        Ok(json)
    }

    /// A vault with these folders, by name, and notes, by id, folder and own
    /// name. A folder's id is `in` and its name. Without one, it can't be read.
    fn vault(session: &BwSession, folders: &[&str], notes: &[(&str, &str, &str)]) -> Result<Notes> {
        let mut all_folders = vec![serde_json::from_value(json!({"id": "in ", "name": "2.not|for|us"}))?];

        for name in folders {
            let folder = stored(&format!("in {name}"), BwNewFolder::new(session, name)?)?;
            all_folders.push(serde_json::from_value(folder)?);
        }

        let notes = notes
            .iter()
            .map(|(id, folder, own)| {
                let folder_id = (*folder != "none").then(|| format!("in {folder}"));
                let note = BwNewCipher::note(session, "user-id", own, "text")?.in_folder(folder_id);

                Ok(serde_json::from_value(stored(id, note)?)?)
            })
            .collect::<Result<_>>()?;

        let folders = read_folders(session, all_folders);

        Ok(Notes { notes, folders })
    }

    #[test]
    fn a_new_notes_folder_is_what_comes_before_the_last_slash() -> Result<()> {
        assert_eq!(split_name("other")?, (None, "other"));
        assert_eq!(split_name("backup/other")?, (Some("backup"), "other"));
        assert_eq!(split_name("a/b/c")?, (Some("a/b"), "c"));

        for name in ["", " ", "/", "/other", "backup/", "a//b", "a/ /b", "backup/ "] {
            assert!(split_name(name).is_err(), "{name:?}");
        }

        Ok(())
    }

    #[test]
    fn notes_are_found_by_their_full_name_only() -> Result<()> {
        let session = session()?;

        let notes = vault(
            &session,
            &["fit", "a/b", "keys"],
            &[
                ("in a folder", "fit", "cv"),
                ("nested", "a/b", "c"),
                ("in none", "none", "plain"),
                ("in none, with a slash", "none", "fit/dotfiles"),
                ("its folder twice", "fit", "fit/again"),
                ("slash in another", "keys", "fit/key"),
                ("unreadable folder", "", "lost"),
            ],
        )?;

        for (wanted, ids) in [
            ("fit/cv", &["in a folder"][..]),
            ("cv", &[]),
            ("a/b/c", &["nested"]),
            ("b/c", &[]),
            ("c", &[]),
            ("plain", &["in none"]),
            ("fit/dotfiles", &["in none, with a slash"]),
            ("fit/fit/again", &["its folder twice"]),
            ("fit/again", &[]),
            ("keys/fit/key", &["slash in another"]),
            ("fit/key", &[]),
            ("lost", &[]),
            ("/lost", &[]),
            // In order of name
            ("fit/", &["in a folder", "in none, with a slash", "its folder twice"]),
            ("a/", &["nested"]),
            ("a/b/", &["nested"]),
            ("fit", &[]),
            ("none/", &[]),
        ] {
            let found: Vec<_> = notes.find(&session, wanted).iter().map(|n| n.id.as_str()).collect();

            assert_eq!(found, ids, "{wanted}");
        }

        Ok(())
    }

    #[test]
    fn the_first_folder_with_exactly_that_name_is_used() -> Result<()> {
        let session = session()?;
        let mut notes = vault(&session, &["fitness", "a/fit", "Fit", "fit", "fit"], &[])?;

        if let Some(last) = notes.folders.last_mut() {
            last.id = "the second".to_string();
        }

        assert_eq!(notes.folder_id("fit"), Some("in fit"));
        assert_eq!(notes.folder_id("a"), None);

        Ok(())
    }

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
