use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

/// What agents from before 0.9.0 kept to log in again. Later ones never see the
/// password: all this is for is taking over from an older one.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub struct BwCredentials {
    pub email: String,
    pub password: String,
    pub server_url: String,
}

/// Whose credentials they are, without the password.
#[derive(Debug, Serialize, Deserialize)]
pub struct BwAccount {
    pub email: String,
    pub server_url: String,
}

impl BwAccount {
    /// Whether it's the account of `email` on `server_url`, however they're
    /// spelled: Bitwarden ignores the case of an email address, and a slash at
    /// the end of the URL makes no difference.
    #[must_use]
    pub fn is(&self, email: &str, server_url: &str) -> bool {
        fn address(email: &str) -> String {
            email.trim().to_lowercase()
        }

        fn server(url: &str) -> &str {
            url.trim().trim_end_matches('/')
        }

        address(&self.email) == address(email) && server(&self.server_url) == server(server_url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_the_same_however_they_are_spelled() {
        let account = BwAccount {
            email: "joe@example.com".into(),
            server_url: "https://bw.example.com".into(),
        };

        assert!(account.is("joe@example.com", "https://bw.example.com"));
        assert!(account.is("Joe@Example.com ", "https://bw.example.com/"));

        assert!(!account.is("jane@example.com", "https://bw.example.com"));
        assert!(!account.is("joe@example.com", "https://example.com"));
        assert!(!account.is("joe@example.com", "https://bw.example.com/other"));
    }
}
