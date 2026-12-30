//! `ubw upgrade`: replace the installed binaries with the latest release's.
//!
//! Same result as running `scripts/install.sh` again, except that it upgrades
//! the `ubw` it's run from, wherever that is, and that nothing is replaced
//! until everything was downloaded, matches the checksums GitHub lists, and
//! the new `ubw` runs. A running agent notices the new file by itself, see
//! [`super::agent::upgrade`].

use std::{
    cmp::Ordering,
    env,
    fmt::Write as _,
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::Args;
use log::info;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::{
    Agent,
    http::StatusCode,
    tls::{RootCerts, TlsConfig},
};

use crate::{
    commands::agent::{
        client::is_older,
        upgrade::{install_path, version_of},
    },
    common::{UBW_APP_NAME, UBW_APP_VERSION},
};

const REPO_URL: &str = "https://github.com/uintptr/ubw";
const LATEST_RELEASE_URL: &str = "https://api.github.com/repos/uintptr/ubw/releases/latest";

/// The Firefox proxy, which `install.sh` installs next to `ubw`.
const UBWMOZ_NAME: &str = "ubwmoz";

/// GitHub's API refuses requests without a user agent.
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a transfer can stall.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one gets in all: plenty for a few megabytes on a slow line.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// A binary is well under 10MB. This only keeps a wrong answer from filling
/// the memory.
const MAX_BINARY_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Args)]
pub struct UpgradeArgs {
    /// only say whether there is a newer version
    #[arg(short, long)]
    pub check: bool,
}

/// A file of a release.
#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    #[serde(rename = "browser_download_url")]
    url: String,
    /// `sha256:<hex>`, worked out by GitHub when the file was uploaded.
    digest: Option<String>,
}

/// The part of GitHub's answer about a release we care about.
#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

impl Release {
    /// The version, which is the tag without its `v`.
    fn version(&self) -> &str {
        self.tag_name.strip_prefix('v').unwrap_or(&self.tag_name)
    }

    fn asset(&self, name: &str) -> Result<&Asset> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .with_context(|| format!("release {} has no {name}", self.tag_name))
    }
}

/// A new binary, written next to the one it's meant to replace so that taking
/// its place is a rename: the old file is there until the new one is, and a
/// running one is left alone. Removed again if it doesn't get that far.
struct Staged {
    tmp: PathBuf,
    target: PathBuf,
}

impl Staged {
    fn new(target: &Path, data: &[u8]) -> Result<Self> {
        let name = target
            .file_name()
            .with_context(|| format!("{} is not a file", target.display()))?;

        let tmp = target.with_file_name(format!(".{}.{}", name.display(), process::id()));

        // Only there if a process with our pid was killed halfway.
        let _ = fs::remove_file(&tmp);

        let staged = Self {
            tmp,
            target: target.to_path_buf(),
        };

        staged
            .write(data)
            .with_context(|| format!("Failed to write {}", staged.tmp.display()))?;

        Ok(staged)
    }

    fn write(&self, data: &[u8]) -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&self.tmp)?;

        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }

    fn replace(&self) -> Result<()> {
        fs::rename(&self.tmp, &self.target).with_context(|| format!("Failed to replace {}", self.target.display()))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Already gone if it was renamed.
        let _ = fs::remove_file(&self.tmp);
    }
}

fn build_http() -> Agent {
    let tls_config = TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build();

    let config = Agent::config_builder()
        .tls_config(tls_config)
        .https_only(true)
        .user_agent(USER_AGENT)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_per_read(Some(READ_TIMEOUT))
        .timeout_global(Some(DOWNLOAD_TIMEOUT))
        // We check statuses ourselves, so a 4xx is a response and not an error.
        .http_status_as_error(false)
        .build();

    Agent::new_with_config(config)
}

fn get(http: &Agent, url: &str) -> Result<Vec<u8>> {
    info!("fetching {url}");

    let mut resp = http.get(url).call().with_context(|| format!("Failed to reach {url}"))?;

    match resp.status() {
        status if status.is_success() => {}
        status @ (StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS) => {
            bail!("GitHub answered {status}. It limits the requests an address can make in an hour: try again later")
        }
        status => bail!("{url} answered {status}"),
    }

    resp.body_mut()
        .with_config()
        .limit(MAX_BINARY_SIZE)
        .read_to_vec()
        .with_context(|| format!("Failed to download {url}"))
}

fn latest_release(http: &Agent) -> Result<Release> {
    let answer = get(http, LATEST_RELEASE_URL)?;
    serde_json::from_slice(&answer).context("Failed to read GitHub's answer about the latest release")
}

/// How version `ours` compares to `latest`. An error if we can't tell, rather
/// than calling ourselves up to date.
fn compare(ours: &str, latest: &str) -> Result<Ordering> {
    if ours == latest {
        Ok(Ordering::Equal)
    } else if is_older(ours, latest) {
        Ok(Ordering::Less)
    } else if is_older(latest, ours) {
        Ok(Ordering::Greater)
    } else {
        bail!("can't compare version {ours} with the latest release, '{latest}'")
    }
}

/// What the files of a release end with for the platform we were built for.
fn platform() -> Result<&'static str> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-amd64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("macos", "x86_64") => Ok("darwin-amd64"),
        ("macos", "aarch64") => Ok("darwin-arm64"),
        (os, arch) => bail!("there are no releases for {os} on {arch}"),
    }
}

/// Check a download against the checksum GitHub lists. That tells a damaged
/// one, not a forged release: both come from GitHub.
fn verify(asset: &Asset, data: &[u8]) -> Result<()> {
    let expected = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .with_context(|| format!("GitHub lists no SHA-256 for {}", asset.name))?;

    let actual = Sha256::digest(data).iter().fold(String::new(), |mut hex, byte| {
        // Writing to a String can't fail.
        let _ = write!(hex, "{byte:02x}");
        hex
    });

    if !actual.eq_ignore_ascii_case(expected) {
        bail!("{} is damaged: its SHA-256 is {actual}, not {expected}", asset.name);
    }

    Ok(())
}

fn download(http: &Agent, asset: &Asset) -> Result<Vec<u8>> {
    println!("Downloading {}", asset.name);

    let data = get(http, &asset.url)?;
    verify(asset, &data)?;
    Ok(data)
}

/// Whether cargo installed the `ubw` in `dir`. It keeps a list of what it put
/// in `bin` right above it, which would be wrong if we replaced the file.
fn is_cargo_installed(dir: &Path) -> bool {
    dir.parent()
        .and_then(|root| fs::read_to_string(root.join(".crates.toml")).ok())
        .is_some_and(|list| list.contains(&format!("\"{UBW_APP_NAME}\"")))
}

/// Put the new binaries in place, once all are written and `ubw` is known to
/// run here and to be `version`.
///
/// `ubw` goes last: its version is what we go by, so if replacing one fails,
/// the next `ubw upgrade` still sees an old version and does it all again.
fn install(version: &str, ubw: (&Path, &[u8]), ubwmoz: Option<(&Path, &[u8])>) -> Result<()> {
    let new_ubwmoz = ubwmoz.map(|(target, data)| Staged::new(target, data)).transpose()?;
    let new_ubw = Staged::new(ubw.0, ubw.1)?;

    let answer = version_of(&new_ubw.tmp).context("the new ubw doesn't run here")?;

    if answer != version {
        bail!("the new ubw says it's version {answer}, not {version}");
    }

    if let Some(new_ubwmoz) = &new_ubwmoz {
        new_ubwmoz.replace()?;
    }

    new_ubw.replace()
}

////////////////////////////////////////////////////////////////////////////////
// PUBLIC
////////////////////////////////////////////////////////////////////////////////

pub fn command_upgrade(args: &UpgradeArgs) -> Result<()> {
    let http = build_http();
    let release = latest_release(&http)?;
    let latest = release.version();

    match compare(UBW_APP_VERSION, latest)? {
        Ordering::Equal => {
            println!("ubw {UBW_APP_VERSION} is the latest version");
            return Ok(());
        }
        Ordering::Greater => {
            println!("ubw {UBW_APP_VERSION} is newer than the latest release, {latest}");
            return Ok(());
        }
        Ordering::Less => println!("ubw {latest} is available, this is {UBW_APP_VERSION}"),
    }

    if args.check {
        return Ok(());
    }

    let exe = env::current_exe().context("Failed to determine path to current executable")?;
    let exe = install_path(exe);
    let exe = fs::canonicalize(&exe).with_context(|| format!("Failed to find {}", exe.display()))?;
    let dir = exe.parent().with_context(|| format!("{} has no directory", exe.display()))?;

    // Someone who doesn't use Firefox may have removed it.
    let ubwmoz = Some(dir.join(UBWMOZ_NAME)).filter(|path| path.exists());

    if is_cargo_installed(dir) {
        let crates = if ubwmoz.is_some() { "ubw ubw-moz" } else { "ubw" };

        bail!(
            "cargo installed {}, so upgrade it with cargo:\n\n    cargo install --git {REPO_URL} --tag {} {crates}\n",
            exe.display(),
            release.tag_name
        );
    }

    let platform = platform()?;

    let ubw_data = download(&http, release.asset(&format!("{UBW_APP_NAME}-{platform}"))?)?;

    let ubwmoz_data = match &ubwmoz {
        Some(_) => Some(download(&http, release.asset(&format!("{UBWMOZ_NAME}-{platform}"))?)?),
        None => None,
    };

    install(latest, (&exe, &ubw_data), ubwmoz.as_deref().zip(ubwmoz_data.as_deref()))?;

    let installed = if ubwmoz.is_some() { "ubw and ubwmoz" } else { "ubw" };

    println!("Installed {installed} {latest} in {}", dir.display());
    println!("If the agent is running, it switches to the new version within a few seconds.");

    if ubwmoz.is_some() {
        println!("Restart Firefox if you use ubw to unlock Bitwarden in it.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use crate::commands::agent::upgrade::tests::Scratch;

    use super::*;

    /// What GitHub answers, cut down to one file with a checksum and one
    /// without.
    const ANSWER: &str = r#"{
        "tag_name": "v1.2.3",
        "draft": false,
        "assets": [
            {
                "name": "ubw-linux-amd64",
                "size": 5,
                "browser_download_url": "https://example.com/ubw-linux-amd64",
                "digest": "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
            },
            {
                "name": "ubwmoz-linux-amd64",
                "size": 5,
                "browser_download_url": "https://example.com/ubwmoz-linux-amd64",
                "digest": null
            }
        ]
    }"#;

    fn script(version: &str) -> Vec<u8> {
        format!("#!/bin/sh\necho 'ubw {version}'\n").into_bytes()
    }

    /// The names of the files in the directory of `path`.
    fn siblings(path: &Path) -> Result<Vec<String>> {
        let dir = path.parent().context("no directory")?;

        let mut names = fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name().display().to_string()))
            .collect::<Result<Vec<_>>>()?;

        names.sort();
        Ok(names)
    }

    #[test]
    fn versions_are_compared_with_the_release() -> Result<()> {
        assert_eq!(compare("0.8.0", "0.8.0")?, Ordering::Equal);
        assert_eq!(compare("0.8.0", "0.8.1")?, Ordering::Less);
        assert_eq!(compare("0.9.0", "0.10.0")?, Ordering::Less);
        assert_eq!(compare("0.8.0", "0.7.2")?, Ordering::Greater);

        // Not "up to date": we don't know.
        assert!(compare("0.8.0", "nightly").is_err());
        assert!(compare("0.8.0", "").is_err());

        Ok(())
    }

    #[test]
    fn release_files_are_found_by_name() -> Result<()> {
        let release: Release = serde_json::from_str(ANSWER)?;

        assert_eq!(release.version(), "1.2.3");
        assert_eq!(
            release.asset("ubw-linux-amd64")?.url,
            "https://example.com/ubw-linux-amd64"
        );
        assert!(release.asset("ubw-linux-riscv64").is_err());

        Ok(())
    }

    #[test]
    fn only_downloads_with_the_right_checksum_pass() -> Result<()> {
        let release: Release = serde_json::from_str(ANSWER)?;
        let asset = release.asset("ubw-linux-amd64")?;

        verify(asset, b"hello")?;
        assert!(verify(asset, b"hell").is_err());
        assert!(verify(asset, b"").is_err());

        // Without one we can't tell, so it doesn't pass.
        assert!(verify(release.asset("ubwmoz-linux-amd64")?, b"hello").is_err());

        Ok(())
    }

    #[test]
    fn this_platform_has_releases() {
        assert!(platform().is_ok());
    }

    #[test]
    fn both_binaries_are_replaced() -> Result<()> {
        let scratch = Scratch::new("install")?;
        let (ubw, ubwmoz) = (scratch.path("ubw"), scratch.path("ubwmoz"));

        fs::write(&ubw, "old")?;
        fs::write(&ubwmoz, "old")?;

        let new = script("9.9.9");
        install("9.9.9", (&ubw, &new), Some((&ubwmoz, b"new moz")))?;

        assert_eq!(version_of(&ubw)?, "9.9.9");
        assert_eq!(fs::read(&ubwmoz)?, b"new moz");
        assert_eq!(fs::metadata(&ubwmoz)?.permissions().mode() & 0o700, 0o700);
        assert_eq!(siblings(&ubw)?, ["ubw", "ubwmoz"]);

        Ok(())
    }

    #[test]
    fn a_missing_ubwmoz_is_not_added() -> Result<()> {
        let scratch = Scratch::new("install-no-moz")?;
        let ubw = scratch.path("ubw");

        fs::write(&ubw, "old")?;
        install("9.9.9", (&ubw, &script("9.9.9")), None)?;

        assert_eq!(version_of(&ubw)?, "9.9.9");
        assert_eq!(siblings(&ubw)?, ["ubw"]);

        Ok(())
    }

    #[test]
    fn nothing_is_replaced_by_a_ubw_that_is_not_right() -> Result<()> {
        let scratch = Scratch::new("install-wrong")?;
        let (ubw, ubwmoz) = (scratch.path("ubw"), scratch.path("ubwmoz"));

        fs::write(&ubw, "old")?;
        fs::write(&ubwmoz, "old moz")?;

        // Another version, one that fails, and one that can't run at all.
        for new in [script("9.9.8"), b"#!/bin/sh\nexit 1\n".to_vec(), vec![0; 64]] {
            assert!(install("9.9.9", (&ubw, &new), Some((&ubwmoz, b"new moz"))).is_err());

            assert_eq!(fs::read(&ubw)?, b"old");
            assert_eq!(fs::read(&ubwmoz)?, b"old moz");
            assert_eq!(siblings(&ubw)?, ["ubw", "ubwmoz"]);
        }

        Ok(())
    }

    #[test]
    fn what_cargo_installed_is_recognized() -> Result<()> {
        let scratch = Scratch::new("cargo")?;
        let bin = scratch.path("bin");
        let list = scratch.path(".crates.toml");

        // Not cargo's directory at all.
        assert!(!is_cargo_installed(&bin));

        // Cargo's, but this ubw isn't.
        fs::write(&list, "[v1]\n\"ubw-moz 0.7.2 (git+https://x)\" = [\"ubwmoz\"]\n")?;
        assert!(!is_cargo_installed(&bin));

        fs::write(&list, "[v1]\n\"ubw 0.7.2 (git+https://x)\" = [\"ubw\"]\n")?;
        assert!(is_cargo_installed(&bin));

        Ok(())
    }
}
