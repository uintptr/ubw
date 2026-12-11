//
// The RPC requests the extension sends the desktop app over SDK IPC, and our
// answers. The JSON shapes are serde's encoding of bitwarden-ipc's
// RpcRequestMessage / IncomingRpcResponseMessage (crates/bitwarden-ipc/src/rpc)
// and of bitwarden-shared-unlock's biometrics requests
// (crates/bitwarden-shared-unlock/src/wasm/biometrics.rs).
//

use anyhow::{Context, Result};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// the topic every request travels on. answers go out on the topic the request names
pub const RPC_REQUEST_TOPIC: &str = "RpcRequestMessage";

const DISCOVER: &str = "DiscoverRequest";
const GET_BIOMETRICS_STATUS: &str = "GetBiometricsStatus";
const UNLOCK_BIOMETRICS: &str = "UnlockBiometrics";
const AUTHENTICATE_BIOMETRICS: &str = "AuthenticateBiometrics";

//
// What we can do for the extension: everything that needs the agent or a
// biometric prompt sits behind this, so the protocol can be tested on its own
//
pub trait Biometrics {
    // the user key, base64 as SymmetricCryptoKey serializes it, once the user
    // is verified. None when they can't be
    fn unlock(&mut self) -> Option<String>;
    // whether the user can be verified, without handing out the key
    fn authenticate(&mut self) -> bool;
}

#[derive(Deserialize)]
struct RequestMessage {
    #[serde(default)]
    request: Value,
    request_id: String,
    request_type: String,
    response_topic: String,
}

#[derive(Serialize)]
enum RpcError {
    RequestDeserialization(String),
    NoHandlerFound,
}

#[derive(Serialize)]
struct ResponseMessage<'a> {
    result: Result<Value, RpcError>,
    request_id: &'a str,
    request_type: &'a str,
}

pub struct Response {
    pub topic: String,
    pub payload: Vec<u8>,
}

pub fn handle<B: Biometrics>(payload: &[u8], biometrics: &mut B) -> Result<Response> {
    let req: RequestMessage = serde_json::from_slice(payload).context("malformed rpc request")?;

    info!("rpc request {}", req.request_type);

    let result = match req.request_type.as_str() {
        DISCOVER => Ok(json!({ "version": env!("CARGO_PKG_VERSION") })),
        //
        // the agent is all the hardware we need, and the old protocol always
        // answered Available as well. whether it can unlock is only known by
        // trying
        //
        GET_BIOMETRICS_STATUS => user_request(&req.request).map(|()| json!("Available")),
        UNLOCK_BIOMETRICS => user_request(&req.request).map(|()| json!({ "user_key": biometrics.unlock() })),
        AUTHENTICATE_BIOMETRICS => Ok(json!(biometrics.authenticate())),
        other => {
            warn!("no handler for rpc request {other}");
            Err(RpcError::NoHandlerFound)
        }
    };

    let res = ResponseMessage {
        result,
        request_id: &req.request_id,
        request_type: &req.request_type,
    };

    Ok(Response {
        payload: serde_json::to_vec(&res)?,
        topic: req.response_topic,
    })
}

//
// GetBiometricsStatusRequest and UnlockBiometricsRequest name the user. The
// agent only ever holds one, so the id itself isn't used: the extension checks
// the key it gets back belongs to that user
//
fn user_request(request: &Value) -> Result<(), RpcError> {
    match request.get("user_id") {
        Some(Value::String(_)) => Ok(()),
        _ => Err(RpcError::RequestDeserialization("missing field `user_id`".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde_json::{Value, json};

    use super::{Biometrics, handle};

    struct Fake(Option<&'static str>);

    impl Biometrics for Fake {
        fn unlock(&mut self) -> Option<String> {
            self.0.map(str::to_owned)
        }

        fn authenticate(&mut self) -> bool {
            self.0.is_some()
        }
    }

    fn call(request_type: &str, request: &Value, biometrics: &mut Fake) -> Result<(String, Value)> {
        let req = json!({
            "request": request,
            "request_id": "1d2c",
            "request_type": request_type,
            "response_topic": "RpcResponseMessage:1d2c",
        });
        let res = handle(&serde_json::to_vec(&req)?, biometrics)?;
        Ok((res.topic, serde_json::from_slice(&res.payload)?))
    }

    #[test]
    fn discover() -> Result<()> {
        let (topic, res) = call("DiscoverRequest", &Value::Null, &mut Fake(None))?;
        assert_eq!(topic, "RpcResponseMessage:1d2c");
        assert_eq!(
            res,
            json!({
                "result": { "Ok": { "version": env!("CARGO_PKG_VERSION") } },
                "request_id": "1d2c",
                "request_type": "DiscoverRequest",
            })
        );
        Ok(())
    }

    #[test]
    fn unlock() -> Result<()> {
        let user = json!({ "user_id": "8c2f6a4e-0000-4000-8000-000000000000" });

        let (_, res) = call("UnlockBiometrics", &user, &mut Fake(Some("a2V5")))?;
        assert_eq!(res.get("result"), Some(&json!({ "Ok": { "user_key": "a2V5" } })));

        let (_, res) = call("UnlockBiometrics", &user, &mut Fake(None))?;
        assert_eq!(res.get("result"), Some(&json!({ "Ok": { "user_key": null } })));

        let (_, res) = call("UnlockBiometrics", &Value::Null, &mut Fake(Some("a2V5")))?;
        assert!(res.pointer("/result/Err/RequestDeserialization").is_some_and(Value::is_string));
        Ok(())
    }

    #[test]
    fn status_and_authenticate() -> Result<()> {
        let user = json!({ "user_id": "8c2f6a4e-0000-4000-8000-000000000000" });

        let (_, res) = call("GetBiometricsStatus", &user, &mut Fake(None))?;
        assert_eq!(res.get("result"), Some(&json!({ "Ok": "Available" })));

        let (_, res) = call("AuthenticateBiometrics", &Value::Null, &mut Fake(Some("a2V5")))?;
        assert_eq!(res.get("result"), Some(&json!({ "Ok": true })));
        Ok(())
    }

    #[test]
    fn unknown_request() -> Result<()> {
        let (_, res) = call("SharedUnlockRequest", &Value::Null, &mut Fake(None))?;
        assert_eq!(res.get("result"), Some(&json!({ "Err": "NoHandlerFound" })));
        Ok(())
    }
}
