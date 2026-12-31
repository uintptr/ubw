use std::io;

/// Keep the user's other processes out of this one's memory, and its memory out
/// of core dumps. Ours holds the vault's key and what it decrypts.
///
/// It's lost when running another program, so every one of ours calls it first
/// thing. Root still gets in.
#[cfg(target_os = "linux")]
pub fn protect_memory() -> io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes integers only, no memory of ours.
    let ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };

    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Keep debuggers out of this process, and its memory out of core dumps. Ours
/// holds the vault's key and what it decrypts.
#[cfg(target_os = "macos")]
pub fn protect_memory() -> io::Result<()> {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };

    // SAFETY: `no_core` is live for the call, which only reads it.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const no_core) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: PT_DENY_ATTACH ignores the other arguments, the address included.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io;

    #[test]
    fn the_process_is_not_dumpable() -> io::Result<()> {
        super::protect_memory()?;

        // SAFETY: PR_GET_DUMPABLE takes no memory of ours.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);

        Ok(())
    }
}
