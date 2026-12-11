//
// The SDK IPC protocol the Bitwarden extension speaks to the desktop app, which
// is all it speaks for biometrics since 2026.11.1.
//
// The extension's DesktopIpcTransport posts
//
//   {"type":"bitwarden-ipc-message",
//    "message":{"destination":"DesktopRenderer","payload":[..],"topic":".."}}
//
// on the native port, and takes back the same shape, or a
// "forwarded-bitwarden-ipc-message" whose "originalSource" names who sent it
// (DesktopMain otherwise). Each payload is a Noise frame (see noise), and the
// requests travel inside them (see rpc).
//
// The real desktop_proxy only relays this to the desktop app. We answer it
// ourselves, as the desktop endpoint the extension asked: the SDK ignores an
// answer that comes from anywhere else.
//

pub mod noise;
pub mod rpc;

use std::fmt;

use anyhow::Result;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use noise::{NoiseResponder, Received};
use rpc::{Biometrics, RPC_REQUEST_TOPIC};

const FORWARDED_MESSAGE_TYPE: &str = "forwarded-bitwarden-ipc-message";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DesktopEndpoint {
    DesktopRenderer,
    DesktopMain,
}

impl fmt::Display for DesktopEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DesktopRenderer => "DesktopRenderer",
            Self::DesktopMain => "DesktopMain",
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Envelope {
    #[serde(rename = "bitwarden-ipc-message")]
    Ipc { message: IpcMessage },
}

#[derive(Deserialize)]
pub struct IpcMessage {
    destination: Value,
    payload: Vec<u8>,
    #[serde(default)]
    topic: Option<String>,
}

#[derive(Serialize)]
struct ForwardedEnvelope<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    message: OutgoingMessage<'a>,
    #[serde(rename = "originalSource")]
    original_source: DesktopEndpoint,
}

#[derive(Serialize)]
struct OutgoingMessage<'a> {
    destination: Value,
    payload: &'a [u8],
    #[serde(skip_serializing_if = "Option::is_none")]
    topic: Option<&'a str>,
}

pub struct IpcResponder<B> {
    noise: NoiseResponder<DesktopEndpoint>,
    biometrics: B,
}

impl<B: Biometrics> IpcResponder<B> {
    pub fn new(biometrics: B) -> Self {
        Self {
            noise: NoiseResponder::default(),
            biometrics,
        }
    }

    //
    // The native messages to send back for one the extension posted. A frame
    // we can't use is logged and dropped: it must not take the port down
    //
    pub fn handle(&mut self, msg: &IpcMessage) -> Vec<String> {
        let Ok(endpoint) = DesktopEndpoint::deserialize(&msg.destination) else {
            warn!("ignoring an ipc message for {}", msg.destination);
            return Vec::new();
        };

        match self.respond(endpoint, msg) {
            Ok(replies) => replies,
            Err(e) => {
                warn!("dropped an ipc message for {endpoint} ({e:#})");
                Vec::new()
            }
        }
    }

    fn respond(&mut self, endpoint: DesktopEndpoint, msg: &IpcMessage) -> Result<Vec<String>> {
        let plain = match self.noise.receive(endpoint, &msg.payload)? {
            Received::Reply(frame) => return Ok(vec![forward(endpoint, &frame, None)?]),
            Received::Nothing => return Ok(Vec::new()),
            Received::Payload(plain) => plain,
        };

        //
        // anything else would be shared unlock traffic, or a payload too large
        // for one noise message (topic IpcFragment), which no request comes
        // anywhere near
        //
        let topic = msg.topic.as_deref().unwrap_or_default();

        if RPC_REQUEST_TOPIC != topic {
            info!("ignoring ipc topic \"{topic}\" for {endpoint}");
            return Ok(Vec::new());
        }

        let res = rpc::handle(&plain, &mut self.biometrics)?;
        let frame = self.noise.seal(&endpoint, &res.payload)?;

        Ok(vec![forward(endpoint, &frame, Some(&res.topic))?])
    }
}

fn forward(source: DesktopEndpoint, payload: &[u8], topic: Option<&str>) -> Result<String> {
    let envelope = ForwardedEnvelope {
        kind: FORWARDED_MESSAGE_TYPE,
        message: OutgoingMessage {
            // the extension's background, as it calls itself
            destination: json!({ "BrowserBackground": { "id": "Own" } }),
            payload,
            topic,
        },
        original_source: source,
    };

    Ok(serde_json::to_string(&envelope)?)
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result, bail};
    use serde_json::{Value, json};

    use super::{
        Envelope, IpcResponder,
        noise::{CipherSuite, Frame, HandshakeStart, TransportFrame},
        rpc::Biometrics,
    };

    struct Unlocked;

    impl Biometrics for Unlocked {
        fn unlock(&mut self) -> Option<String> {
            Some("a2V5".to_owned())
        }

        fn authenticate(&mut self) -> bool {
            true
        }
    }

    fn post(responder: &mut IpcResponder<Unlocked>, payload: &[u8], topic: Option<&str>) -> Result<Vec<Value>> {
        let raw = json!({
            "type": "bitwarden-ipc-message",
            "message": { "destination": "DesktopRenderer", "payload": payload, "topic": topic },
        });
        let Envelope::Ipc { message } = serde_json::from_value(raw)?;
        let mut out = Vec::new();
        for reply in responder.handle(&message) {
            out.push(serde_json::from_str(&reply)?);
        }
        Ok(out)
    }

    // a reply's envelope without its payload, and the payload
    fn split(reply: &Value) -> Result<(Value, Vec<u8>)> {
        let mut envelope = reply.clone();
        let payload = envelope
            .pointer_mut("/message")
            .and_then(Value::as_object_mut)
            .and_then(|message| message.remove("payload"))
            .context("reply without a payload")?;
        Ok((envelope, serde_json::from_value(payload)?))
    }

    #[test]
    fn handshake_then_unlock() -> Result<()> {
        let mut responder = IpcResponder::new(Unlocked);

        //
        // the extension's side, through the native message envelopes
        //
        let mut handshake = snow::Builder::new("Noise_NN_P256_AESGCM_SHA256".parse()?).build_initiator()?;
        let mut noise_frame = vec![0u8; 65535];
        let len = handshake.write_message(&[], &mut noise_frame)?;
        noise_frame.truncate(len);

        let hello = Frame::HandshakeStart(HandshakeStart {
            ciphersuite: CipherSuite::Noise_NN_P256_AESGCM_SHA256,
            noise_frame,
        });

        let replies = post(&mut responder, &hello.to_cbor()?, None)?;
        let [reply] = replies.as_slice() else {
            bail!("expected one reply")
        };
        let (envelope, payload) = split(reply)?;
        assert_eq!(
            envelope,
            json!({
                "type": "forwarded-bitwarden-ipc-message",
                "message": { "destination": { "BrowserBackground": { "id": "Own" } } },
                "originalSource": "DesktopRenderer",
            })
        );

        let Frame::HandshakeFinish(finish) = Frame::from_cbor(&payload)? else {
            bail!("not a handshake finish");
        };
        handshake.read_message(&finish, &mut vec![0u8; 65535])?;
        let transport = handshake.into_stateless_transport_mode()?;

        let request = json!({
            "request": { "user_id": "8c2f6a4e-0000-4000-8000-000000000000" },
            "request_id": "77",
            "request_type": "UnlockBiometrics",
            "response_topic": "RpcResponseMessage:77",
        });
        let plain = serde_json::to_vec(&request)?;
        let mut sealed = vec![0u8; plain.len().saturating_add(16)];
        let len = transport.write_message(1, &plain, &mut sealed)?;
        sealed.truncate(len);
        let frame = Frame::TransportFrame(TransportFrame {
            payload: serde_bytes::ByteBuf::from(sealed),
            nonce: 1,
        });

        let replies = post(&mut responder, &frame.to_cbor()?, Some("RpcRequestMessage"))?;
        let [reply] = replies.as_slice() else {
            bail!("expected one reply")
        };
        let (envelope, payload) = split(reply)?;
        assert_eq!(
            envelope.pointer("/message/topic"),
            Some(&json!("RpcResponseMessage:77"))
        );

        let Frame::TransportFrame(frame) = Frame::from_cbor(&payload)? else {
            bail!("not a transport frame");
        };
        let mut plain = vec![0u8; frame.payload.len()];
        let len = transport.read_message(frame.nonce, &frame.payload, &mut plain)?;
        plain.truncate(len);
        let res: Value = serde_json::from_slice(&plain)?;
        assert_eq!(res.get("result"), Some(&json!({ "Ok": { "user_key": "a2V5" } })));
        Ok(())
    }

    #[test]
    fn other_destinations_are_ignored() -> Result<()> {
        let mut responder = IpcResponder::new(Unlocked);
        let raw = json!({
            "type": "bitwarden-ipc-message",
            "message": { "destination": { "BrowserBackground": { "id": "Own" } }, "payload": [1, 2] },
        });
        let Envelope::Ipc { message } = serde_json::from_value(raw)?;
        assert_eq!(responder.handle(&message), Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn legacy_messages_are_not_ipc() {
        let legacy = json!({ "appId": "x", "message": { "command": "setupEncryption", "messageId": 1 } });
        assert!(serde_json::from_value::<Envelope>(legacy).is_err());
    }
}
