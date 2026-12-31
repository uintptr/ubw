use thiserror::Error;

pub type Result<T> = core::result::Result<T, Error>;
#[derive(Debug, Error)]
pub enum Error {
    //
    // 1st party
    //
    #[error("Authentication not found")]
    AuthNotFoundError,
    #[error("The account's key derivation settings are missing or beyond what Bitwarden allows")]
    InvalidKDF,
    #[error("The account derives its key with a KDF ubw doesn't know (type {0})")]
    UnsupportedKDF(u8),
    #[error("The item is in a format ubw doesn't read (version {0})")]
    UnsupportedItemFormat(String),
    #[error("Data directory not found")]
    DataDirNotFound,
    #[error("Cache file not found")]
    CacheFileNotFound,
    #[error("Cache expired")]
    CacheExpired,
    #[error("Missing parameter: {0}")]
    MissingParamError(String),
    #[error("TOTP not found")]
    TotpNotFound,
    #[error("TOTP not implemented")]
    TotpNotImplemented,
    #[error("Client UID not found")]
    ClientUidNotFound,
    #[error("Invalid command format")]
    InvalidCommandFormat,
    #[error("Command not found: {command}")]
    CommandNotFound { command: String },
    #[error("Command Not Implemented")]
    CommandNotImplemented,
    #[error("Command empty key")]
    CommandEmptyKey,
    #[error("Command empty value")]
    CommandEmptyValue,
    #[error("Login Not Found")]
    LoginNotFound,
    #[error("Password Not Found")]
    PasswordNotFound,
    #[error("Client Verification Failure")]
    ClientVerificationFailure,
    #[error("Shutdown Requested")]
    Shutdown,
    #[error("Authentication Failure: {0}")]
    AuthRefused(String),
    #[error("Unknown type={0}")]
    UnknownTypeInt(u64),
    #[error("Basename failure")]
    BasenameError,
    #[error("Invalid Command")]
    CommandInvalid,
    #[error("Command Data Missing")]
    CommandDataMissing,
    #[error("Key Generation Failure")]
    KeyGenFailure,
    #[error("Key Agreement Failure")]
    KeyAgreementFailure,
    #[error("Hello Failure")]
    HelloFailure,
    #[error("Invalid Command Response")]
    InvalidCommandResponse,
    #[error("The agent isn't logged in")]
    NotLoggedIn,
    #[error("The agent failed: {0}")]
    Agent(String),
    #[error("Unexpected HTTP status: {0}")]
    HttpStatus(u16),
    #[error("The server refused the request with HTTP {status}: {message}")]
    HttpRejected { status: u16, message: String },

    //
    // 2d party
    //
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error(transparent)]
    Casting(#[from] std::num::TryFromIntError),
    #[error(transparent)]
    TimeError(#[from] std::time::SystemTimeError),

    //
    // 3rd party
    //
    #[error(transparent)]
    HttpError(#[from] ureq::Error),
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
    #[error(transparent)]
    BwCryptoError(#[from] bitwarden_crypto::CryptoError),
    #[error(transparent)]
    SealedItemError(#[from] bitwarden_crypto::safe::DataEnvelopeError),
    #[error(transparent)]
    TotpSecretError(#[from] totp_rs::SecretParseError),
    #[error(transparent)]
    TotpError(#[from] totp_rs::TotpError),
    #[error(transparent)]
    WhoAmIError(#[from] whoami::Error),
    #[error(transparent)]
    CrytoError(#[from] orion::errors::UnknownCryptoError),
}
