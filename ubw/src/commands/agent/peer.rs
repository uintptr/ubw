//! Who is at the other end of a socket.

use std::os::unix::net::UnixStream;

#[cfg(target_os = "linux")]
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use ubitwarden::error::Error;

#[cfg(target_os = "linux")]
fn credentials(client: &UnixStream) -> Result<libc::ucred> {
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
        Ok(cred)
    } else {
        Err(Error::ClientUidNotFound).context("getsockopt(SO_PEERCRED) failed - unable to get client credentials")
    }
}

#[cfg(target_os = "linux")]
pub fn uid(client: &UnixStream) -> Result<u32> {
    Ok(credentials(client)?.uid)
}

/// The process at the other end, if the system tells.
#[cfg(target_os = "linux")]
pub fn pid(client: &UnixStream) -> Option<i32> {
    credentials(client).ok().map(|cred| cred.pid)
}

/// Only used to find the display to ask on, which macOS doesn't need.
#[cfg(not(target_os = "linux"))]
pub fn pid(_client: &UnixStream) -> Option<i32> {
    None
}
