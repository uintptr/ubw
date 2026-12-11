use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow};

const UBW_MOZ_DATA_DIR: &str = env!("CARGO_PKG_NAME");

const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;

//
// The data dir holds the proxy log, which is nobody's business but its owner's.
// Older releases created both with the default umask, which left them readable
// by every local account, so the mode of existing ones is corrected as well.
//
pub fn init_data_dir() -> Result<PathBuf> {
    let data_dir = dirs::data_dir().ok_or_else(|| anyhow!("unable to find data dir"))?;
    let data_dir = data_dir.join(UBW_MOZ_DATA_DIR);

    if !data_dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIR_MODE)
            .create(&data_dir)
            .with_context(|| format!("failed to create data directory at {}", data_dir.display()))?;
    }

    fs::set_permissions(&data_dir, Permissions::from_mode(PRIVATE_DIR_MODE))
        .with_context(|| format!("failed to restrict access to {}", data_dir.display()))?;

    Ok(data_dir)
}

//
// Creates path readable by its owner only, or restricts it to that if it exists
//
pub fn init_private_file(path: &Path) -> Result<()> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;

    fs::set_permissions(path, Permissions::from_mode(PRIVATE_FILE_MODE))
        .with_context(|| format!("failed to restrict access to {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        process,
    };

    use anyhow::Result;

    use super::init_private_file;

    #[test]
    fn existing_file_is_restricted() -> Result<()> {
        let path = env::temp_dir().join(format!("ubw-moz-perm-test-{}", process::id()));

        fs::OpenOptions::new().create(true).append(true).mode(0o664).open(&path)?;
        init_private_file(&path)?;
        let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
        fs::remove_file(&path)?;

        assert_eq!(mode, 0o600);
        Ok(())
    }
}
