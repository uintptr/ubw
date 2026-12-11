use anyhow::{Result, bail};
use localauthentication_rs::{LAPolicy, LocalAuthentication};
//
// Not used directly. Depending on swift-rs 1.0.9 moves localauthentication-rs's
// swift-rs to it too, and older ones fail to link with Xcode 27 (undefined
// _lacontext_* symbols). Cargo.lock isn't tracked, so a stale one would keep them.
//
use swift_rs as _;

pub fn biometric_login() -> Result<()> {
    let local_authentication = LocalAuthentication::new();

    let authenticated = local_authentication.evaluate_policy(
        LAPolicy::DeviceOwnerAuthenticationWithBiometrics,
        "Use Touch ID to Unlock",
    );

    if authenticated { Ok(()) } else { bail!("Auth failure") }
}
