use std::time::Duration;

use log::info;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use ureq::{
    Agent,
    http::StatusCode,
    tls::{RootCerts, TlsConfig},
};
use zeroize::Zeroizing;

use crate::{
    api_types::{BwAuth, BwCipher, BwCipherType, BwFolder, BwNewCipher, BwNewFolder, BwPreLogin, BwSync},
    crypto::build_password_hash,
    error::{Error, Result},
};

const UBW_DEVICE_ID: &str = "2c28ca63-da34-452d-9d54-3180c2d1165e";

/// The `client_id` we log in with. A refresh token only works for the same one.
const CLIENT_ID: &str = "web";

/// Sent as `Bitwarden-Client-Name`, matching the `client_id` we log in with.
const CLIENT_NAME: &str = "web";

/// Sent as `Bitwarden-Client-Version`. Vaultwarden 1.38.0 refuses to log in a
/// client that leaves it out, and the version gates what the server expects
/// of us. 2026.10.1 is the first that says we handle V2 encryption, without
/// which the server refuses to log in to a V2 account.
const CLIENT_VERSION: &str = "2026.10.1";

/// Applies to the whole request, connect and body read included.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// ureq defaults to 10MB, which a large vault could realistically exceed.
const MAX_BODY_SIZE: u64 = 64 * 1024 * 1024;

/// How much of a refusal's body we quote in the error: enough for the
/// server's message, not a proxy's whole error page.
const MAX_REFUSAL_CHARS: usize = 512;

/// How much of a refusal's body we read at all.
const MAX_REFUSAL_BODY: u64 = 64 * 1024;

/// Build the HTTP agent used for every request of a [`BwApi`].
///
/// Certificates are validated against the OS trust store so that self-hosted
/// servers using a privately issued certificate keep working.
fn build_agent() -> Agent {
    let tls_config = TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build();

    let config = Agent::config_builder()
        .tls_config(tls_config)
        .timeout_global(Some(HTTP_TIMEOUT))
        // We check statuses ourselves, so a 4xx is a response and not an error.
        .http_status_as_error(false)
        .build();

    Agent::new_with_config(config)
}

#[derive(Debug, Serialize)]
struct BwPreLoginRequest<'a> {
    pub email: &'a str,
}

#[derive(Debug, Deserialize)]
struct BwCipherResponse {
    #[serde(rename = "continuationToken")]
    pub continuation_token: Option<String>,
    pub data: Vec<BwCipher>,
}

#[derive(Debug, Deserialize)]
struct BwFolderResponse {
    data: Vec<BwFolder>,
}

/// What renewing a session returns: less than logging in does.
#[derive(Deserialize)]
struct BwRefreshed {
    access_token: String,
    /// Left out by a server that keeps the one we have.
    refresh_token: Option<String>,
    expires_in: u64,
}

/// The part of a newly created cipher or folder we care about.
#[derive(Debug, Deserialize)]
struct BwCreated {
    id: String,
}

/// What storing a new item takes to know about the account.
#[derive(Debug, Deserialize)]
pub struct BwAccountInfo {
    /// The user's id, which a new item names as `encryptedFor`.
    pub id: String,
    /// The user key, encrypted, as logging in now would return it.
    key: String,
}

impl BwAccountInfo {
    /// Whether the account still has the key we logged in with. Rotating it or
    /// upgrading the account to V2 replaces it, and a session outlives that.
    /// Changing the password also shows up here: it encrypts the key anew.
    #[must_use]
    pub fn has_key_of(&self, auth: &BwAuth) -> bool {
        self.key == auth.key
    }
}

/// What a refusal says: the JSON error's `message` and any validation errors
/// when the server sent one, else the start of whatever it sent, else the
/// status's own reason.
fn refusal_message(status: StatusCode, body: &str) -> String {
    let body = body.trim();

    if body.is_empty() {
        return status.canonical_reason().unwrap_or("no reason given").to_string();
    }

    let message = serde_json::from_str::<serde_json::Value>(body).ok().and_then(|json| {
        // The token endpoint answers in OAuth's shape instead.
        if json.get("message").is_none() {
            let error = json.get("error")?.as_str()?;

            return Some(match json.get("error_description").and_then(|d| d.as_str()) {
                Some(description) => format!("{description} ({error})"),
                None => error.to_string(),
            });
        }

        let message = json.get("message")?.as_str()?;

        Some(match json.get("validationErrors").filter(|v| !v.is_null()) {
            Some(errors) => format!("{message} {errors}"),
            None => message.to_string(),
        })
    });

    message.unwrap_or_else(|| body.chars().take(MAX_REFUSAL_CHARS).collect())
}

pub struct BwApi {
    agent: Agent,
    email: String,
    server: String,
}

impl BwApi {
    pub fn new<E, S>(email: E, server: S) -> Result<Self>
    where
        E: AsRef<str>,
        S: AsRef<str>,
    {
        Ok(Self {
            agent: build_agent(),
            email: email.as_ref().into(),
            server: server.as_ref().into(),
        })
    }

    /// Read a response body, failing on a non success status.
    fn read_body(mut resp: ureq::http::Response<ureq::Body>) -> Result<String> {
        let status = resp.status();

        if !status.is_success() {
            return Err(Error::HttpStatus(status.as_u16()));
        }

        let body = resp.body_mut().with_config().limit(MAX_BODY_SIZE).read_to_string()?;

        Ok(body)
    }

    /// Authenticated GET returning a deserialized body.
    fn get_json<T>(&self, url: &str, auth: &BwAuth) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let resp = self
            .agent
            .get(url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Authorization", format!("Bearer {}", auth.access_token))
            .call()?;

        let body = Self::read_body(resp)?;

        Ok(serde_json::from_str(&body)?)
    }

    /// Authenticated POST of a JSON body, returning the deserialized response.
    ///
    /// A refusal keeps what the server said, such as which field failed its
    /// validation, since the status alone rarely explains it.
    fn post_json<B, T>(&self, url: &str, auth: &BwAuth, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let mut resp = self
            .agent
            .post(url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Authorization", format!("Bearer {}", auth.access_token))
            .header("Content-Type", "application/json")
            .send(serde_json::to_string(body)?)?;

        Self::check_refusal(&mut resp)?;

        let body = Self::read_body(resp)?;

        Ok(serde_json::from_str(&body)?)
    }

    /// Fail with what the server said when it refused the request.
    fn check_refusal(resp: &mut ureq::http::Response<ureq::Body>) -> Result<()> {
        let status = resp.status();

        if status.is_success() {
            return Ok(());
        }

        let body = resp
            .body_mut()
            .with_config()
            .limit(MAX_REFUSAL_BODY)
            .read_to_string()
            .unwrap_or_default();

        Err(Error::HttpRejected {
            status: status.as_u16(),
            message: refusal_message(status, &body),
        })
    }

    /// The vault's items of one type, leaving out the trash.
    fn ciphers_with_type(&self, auth: &BwAuth, cipher_type: BwCipherType) -> Result<Vec<BwCipher>> {
        let mut cont_token = None;

        let mut ciphers = Vec::new();
        let type_id = cipher_type as u8;

        loop {
            let ciphers_url = if let Some(token) = cont_token {
                format!("{}/api/ciphers?continuationToken={token}&type={type_id}", self.server)
            } else {
                format!("{}/api/ciphers?type={type_id}", self.server)
            };

            let resp: BwCipherResponse = self.get_json(&ciphers_url, auth)?;

            // Trashed items stay in the vault until the trash is emptied, but
            // nothing in there should be offered or used. The type is ours to
            // check: Vaultwarden returns every item whatever we ask for.
            ciphers.extend(resp.data.into_iter().filter(|c| !c.deleted() && c.cipher_type == cipher_type));

            if let Some(token) = resp.continuation_token {
                cont_token = Some(token);
            } else {
                break;
            }
        }

        Ok(ciphers)
    }

    ////////////////////////////////////////////////////////////////////////////
    // PUBLIC
    ////////////////////////////////////////////////////////////////////////////

    pub fn auth<S>(&self, password: S) -> Result<BwAuth>
    where
        S: AsRef<str>,
    {
        info!("doing remote auth");

        let auth_url = format!("{}/identity/connect/token", self.server);

        let pre = self.prelogin()?;

        let password_hash = build_password_hash(&pre.kdf()?, &self.email, password.as_ref())?;

        let login_req = [
            ("grant_type", "password"),
            ("username", self.email.as_str()),
            ("password", password_hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", CLIENT_ID),
            ("deviceType", "10"),
            ("deviceIdentifier", UBW_DEVICE_ID),
            ("deviceName", "ubw"),
        ];

        let mut resp = self
            .agent
            .post(&auth_url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .send_form(login_req)?;

        // A wrong password and a client the server won't accept both come
        // back as a 400: only the body tells them apart.
        if let Err(Error::HttpRejected { message, .. }) = Self::check_refusal(&mut resp) {
            return Err(Error::AuthRefused(message));
        }

        let text = Zeroizing::new(Self::read_body(resp)?);
        let auth: BwAuth = serde_json::from_str(&text)?;

        Ok(auth)
    }

    /// Renew the access token with the refresh token, so without the password.
    ///
    /// Fails with [`Error::AuthRefused`] if the server no longer takes the
    /// refresh token, which happens when it expires, or when the password
    /// changes. Any other error may well be temporary.
    pub fn refresh(&self, auth: &BwAuth) -> Result<BwAuth> {
        info!("renewing the session");

        let refresh_token = auth
            .refresh_token
            .as_deref()
            .ok_or_else(|| Error::AuthRefused("the session can't be renewed".to_string()))?;

        let mut resp = self
            .agent
            .post(&format!("{}/identity/connect/token", self.server))
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .send_form([
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", CLIENT_ID),
            ])?;

        match Self::check_refusal(&mut resp) {
            Err(Error::HttpRejected {
                status: 400 | 401,
                message,
            }) => return Err(Error::AuthRefused(message)),
            other => other?,
        }

        let text = Zeroizing::new(Self::read_body(resp)?);
        let refreshed: BwRefreshed = serde_json::from_str(&text)?;

        // The rest, such as the user key, only comes with a login.
        let mut renewed = auth.clone();
        renewed.access_token = refreshed.access_token;
        renewed.expires_in = refreshed.expires_in;
        if refreshed.refresh_token.is_some() {
            renewed.refresh_token = refreshed.refresh_token;
        }

        Ok(renewed)
    }

    pub fn sync(&self, auth: &BwAuth) -> Result<BwSync> {
        let sync_url = format!("{}/api/sync?excludeDomains=true", self.server);

        self.get_json(&sync_url, auth)
    }

    pub fn cipher<I>(&self, auth: &BwAuth, id: I) -> Result<BwCipher>
    where
        I: AsRef<str>,
    {
        let url = format!("{}/api/ciphers/{}", self.server, id.as_ref());

        self.get_json(&url, auth)
    }

    pub fn ciphers(&self, auth: &BwAuth) -> Result<Vec<BwCipher>> {
        let mut cont_token = None;

        let mut ciphers = Vec::new();

        loop {
            let ciphers_url = if let Some(token) = cont_token {
                format!("{}/api/ciphers?continuationToken={token}", self.server)
            } else {
                format!("{}/api/ciphers", self.server)
            };

            let resp: BwCipherResponse = self.get_json(&ciphers_url, auth)?;

            ciphers.extend(resp.data);

            if let Some(token) = resp.continuation_token {
                cont_token = Some(token);
            } else {
                break;
            }
        }

        Ok(ciphers)
    }

    pub fn ssh_keys(&self, auth: &BwAuth) -> Result<Vec<BwCipher>> {
        self.ciphers_with_type(auth, BwCipherType::Ssh)
    }

    pub fn account_info(&self, auth: &BwAuth) -> Result<BwAccountInfo> {
        let url = format!("{}/api/accounts/profile", self.server);

        self.get_json(&url, auth)
    }

    pub fn notes(&self, auth: &BwAuth) -> Result<Vec<BwCipher>> {
        self.ciphers_with_type(auth, BwCipherType::Note)
    }

    /// Store a new item in the personal vault, returning its id.
    pub fn create_cipher(&self, auth: &BwAuth, cipher: &BwNewCipher) -> Result<String> {
        let url = format!("{}/api/ciphers", self.server);

        let created: BwCreated = self.post_json(&url, auth, cipher)?;

        Ok(created.id)
    }

    /// The folders of the personal vault.
    pub fn folders(&self, auth: &BwAuth) -> Result<Vec<BwFolder>> {
        let url = format!("{}/api/folders", self.server);

        let resp: BwFolderResponse = self.get_json(&url, auth)?;

        Ok(resp.data)
    }

    /// Create a folder in the personal vault, returning its id.
    pub fn create_folder(&self, auth: &BwAuth, folder: &BwNewFolder) -> Result<String> {
        let url = format!("{}/api/folders", self.server);

        let created: BwCreated = self.post_json(&url, auth, folder)?;

        Ok(created.id)
    }

    pub fn logins(&self, auth: &BwAuth) -> Result<Vec<BwCipher>> {
        self.ciphers_with_type(auth, BwCipherType::Login)
    }

    pub fn login<I>(&self, auth: &BwAuth, id: I) -> Result<BwCipher>
    where
        I: AsRef<str>,
    {
        self.cipher(auth, id)
    }

    pub fn prelogin(&self) -> Result<BwPreLogin> {
        let prelogin_url = format!("{}/identity/accounts/prelogin", self.server);

        let req_data = BwPreLoginRequest { email: &self.email };

        let resp = self
            .agent
            .post(&prelogin_url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Content-Type", "application/json")
            .send(serde_json::to_string(&req_data)?)?;

        let body = Self::read_body(resp)?;

        Ok(serde_json::from_str(&body)?)
    }
}

#[cfg(test)]
mod tests {
    use ureq::http::StatusCode;

    use super::{BwAccountInfo, MAX_REFUSAL_CHARS, refusal_message};
    use crate::{api_types::BwAuth, error::Result};

    #[test]
    fn a_replaced_account_key_is_noticed() -> Result<()> {
        let account: BwAccountInfo = serde_json::from_str(r#"{"id":"user-id","key":"2.new","email":"a@b.c"}"#)?;

        for (key, same) in [("2.new", true), ("2.old", false)] {
            let mut auth = BwAuth::default();
            auth.key = key.to_string();

            assert_eq!(account.has_key_of(&auth), same);
        }

        Ok(())
    }

    #[test]
    fn refusal_message_uses_the_servers_message() {
        let body = r#"{"message":"The model state is invalid.","validationErrors":{"Name":["required"]}}"#;

        assert_eq!(
            refusal_message(StatusCode::BAD_REQUEST, body),
            r#"The model state is invalid. {"Name":["required"]}"#
        );
        assert_eq!(
            refusal_message(StatusCode::BAD_REQUEST, r#"{"message":"nope","validationErrors":null}"#),
            "nope"
        );
    }

    #[test]
    fn refusal_message_reads_token_errors() {
        let body = r#"{"error":"version_header_missing","error_description":"No client version header found."}"#;
        assert_eq!(
            refusal_message(StatusCode::BAD_REQUEST, body),
            "No client version header found. (version_header_missing)"
        );
        assert_eq!(
            refusal_message(StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#),
            "invalid_grant"
        );
    }

    #[test]
    fn refusal_message_without_a_message_falls_back_to_the_body() {
        let body = r#"{"detail":"bad token"}"#;
        assert_eq!(refusal_message(StatusCode::BAD_REQUEST, body), body);

        let page = "<html>".repeat(1000);
        assert_eq!(
            refusal_message(StatusCode::BAD_GATEWAY, &page).chars().count(),
            MAX_REFUSAL_CHARS
        );
    }

    #[test]
    fn refusal_message_for_an_empty_body_is_the_status_reason() {
        assert_eq!(refusal_message(StatusCode::UNAUTHORIZED, ""), "Unauthorized");
        assert_eq!(refusal_message(StatusCode::NOT_FOUND, " \n"), "Not Found");
    }
}
