//
// The responder half of the Noise NN tunnel that the extension's SDK IPC runs
// every message through. It mirrors bitwarden-ipc's NoiseCryptoProvider
// (bitwarden/sdk-internal, crates/bitwarden-ipc/src/crypto_provider/noise):
//
//   extension                         ubwmoz
//       |--- HandshakeStart -------------->|
//       |<-- HandshakeFinish --------------|
//       |--- TransportFrame (encrypted) -->|
//       |<-- TransportFrame (encrypted) ---|
//
// The extension always initiates, and starts over with a new handshake every
// 5 minutes. A TransportFrame for a session we don't have (we were restarted
// while it kept its own) is answered with CryptoInvalidated, which makes it
// drop the session and shake hands again.
//
// NN authenticates nobody. Like the real desktop app, we rely on the native
// messaging pipe being private to the browser and us.
//
// Frames are CBOR. Their field types follow the SDK's exactly: the handshake
// frames are Vec<u8> (CBOR arrays of integers), the transport payload is a
// serde_bytes buffer (a CBOR byte string).
//

use std::{collections::HashMap, fmt::Display, hash::Hash};

use anyhow::{Context, Result, anyhow};
use log::info;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use snow::{Builder, StatelessTransportState};

// http://noiseprotocol.org/noise.html#message-format
const NOISE_MAX_MESSAGE_LEN: usize = 65535;
const NOISE_TAG_LEN: usize = 16;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names, non_camel_case_types)]
pub enum CipherSuite {
    Noise_NN_25519_ChaChaPoly_BLAKE2s,
    Noise_NN_25519_AESGCM_SHA256,
    Noise_NN_P256_AESGCM_SHA256,
}

impl CipherSuite {
    fn name(self) -> &'static str {
        match self {
            Self::Noise_NN_25519_ChaChaPoly_BLAKE2s => "Noise_NN_25519_ChaChaPoly_BLAKE2s",
            Self::Noise_NN_25519_AESGCM_SHA256 => "Noise_NN_25519_AESGCM_SHA256",
            Self::Noise_NN_P256_AESGCM_SHA256 => "Noise_NN_P256_AESGCM_SHA256",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct HandshakeStart {
    pub ciphersuite: CipherSuite,
    pub noise_frame: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct TransportFrame {
    pub payload: ByteBuf,
    pub nonce: u64,
}

#[derive(Serialize, Deserialize)]
pub enum Frame {
    HandshakeStart(HandshakeStart),
    HandshakeFinish(Vec<u8>),
    TransportFrame(TransportFrame),
    CryptoInvalidated,
}

impl Frame {
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer).context("failed to encode a noise frame")?;
        Ok(buffer)
    }

    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        ciborium::from_reader(data).context("failed to decode a noise frame")
    }
}

pub enum Received {
    // the plaintext of a transport frame
    Payload(Vec<u8>),
    // a frame of our own to send back, outside any session
    Reply(Vec<u8>),
    // the frame needs no answer
    Nothing,
}

struct Session {
    transport: StatelessTransportState,
    // the last nonce used in each direction. Nonces start at 1 and only ever
    // go up: one used twice with the same key breaks the cipher
    send_nonce: u64,
    receive_nonce: u64,
}

//
// One session per endpoint the extension addresses us as, like the SDK keeps
// one per peer. P is that endpoint.
//
pub struct NoiseResponder<P> {
    sessions: HashMap<P, Session>,
}

impl<P: Eq + Hash> Default for NoiseResponder<P> {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }
}

impl<P: Eq + Hash + Display> NoiseResponder<P> {
    pub fn receive(&mut self, peer: P, data: &[u8]) -> Result<Received> {
        match Frame::from_cbor(data)? {
            Frame::HandshakeStart(start) => {
                let (finish, session) = respond_to_handshake(&start)?;
                info!("noise session as {peer} ({})", start.ciphersuite.name());
                // a new handshake replaces whatever session there was
                self.sessions.insert(peer, session);
                Ok(Received::Reply(Frame::HandshakeFinish(finish).to_cbor()?))
            }
            Frame::TransportFrame(frame) => {
                let Some(session) = self.sessions.get_mut(&peer) else {
                    info!("no noise session as {peer}, asking for a new handshake");
                    return Ok(Received::Reply(Frame::CryptoInvalidated.to_cbor()?));
                };
                Ok(Received::Payload(session.open(&frame)?))
            }
            Frame::CryptoInvalidated => {
                info!("noise session as {peer} invalidated by the extension");
                self.sessions.remove(&peer);
                Ok(Received::Nothing)
            }
            // only an initiator waits for one of these, and we never initiate
            Frame::HandshakeFinish(_) => Ok(Received::Nothing),
        }
    }

    // encrypts payload for peer, as a ready to send TransportFrame
    pub fn seal(&mut self, peer: &P, payload: &[u8]) -> Result<Vec<u8>> {
        let session = self.sessions.get_mut(peer).ok_or_else(|| anyhow!("no noise session"))?;
        Frame::TransportFrame(session.seal(payload)?).to_cbor()
    }
}

fn respond_to_handshake(start: &HandshakeStart) -> Result<(Vec<u8>, Session)> {
    let params = start.ciphersuite.name().parse().context("unsupported noise cipher suite")?;

    let mut handshake = Builder::new(params)
        .build_responder()
        .context("failed to set up the noise handshake")?;

    let mut buf = vec![0u8; NOISE_MAX_MESSAGE_LEN];

    handshake
        .read_message(&start.noise_frame, &mut buf)
        .context("invalid noise handshake start")?;

    let len = handshake
        .write_message(&[], &mut buf)
        .context("failed to write the noise handshake response")?;

    buf.truncate(len);

    let transport = handshake
        .into_stateless_transport_mode()
        .context("noise handshake didn't complete")?;

    let session = Session {
        transport,
        send_nonce: 0,
        receive_nonce: 0,
    };

    Ok((buf, session))
}

impl Session {
    fn open(&mut self, frame: &TransportFrame) -> Result<Vec<u8>> {
        //
        // a replayed (or reordered) frame. the SDK drops those too
        //
        if frame.nonce <= self.receive_nonce {
            return Err(anyhow!("replayed noise nonce {}", frame.nonce));
        }

        let mut plain = vec![0u8; frame.payload.len()];

        let len = self
            .transport
            .read_message(frame.nonce, &frame.payload, &mut plain)
            .context("failed to decrypt a noise transport frame")?;

        plain.truncate(len);
        self.receive_nonce = frame.nonce;

        Ok(plain)
    }

    fn seal(&mut self, payload: &[u8]) -> Result<TransportFrame> {
        let nonce = self.send_nonce.checked_add(1).ok_or_else(|| anyhow!("noise nonce exhausted"))?;

        let mut buf = vec![0u8; payload.len().saturating_add(NOISE_TAG_LEN)];

        let len = self
            .transport
            .write_message(nonce, payload, &mut buf)
            .context("failed to encrypt a noise transport frame")?;

        buf.truncate(len);
        self.send_nonce = nonce;

        Ok(TransportFrame {
            payload: ByteBuf::from(buf),
            nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, bail};
    use serde_bytes::ByteBuf;
    use snow::{Builder, StatelessTransportState};

    use super::{CipherSuite, Frame, HandshakeStart, NoiseResponder, Received, TransportFrame};

    //
    // the extension's side of the tunnel, as bitwarden-ipc runs it
    //
    struct Initiator {
        transport: StatelessTransportState,
        send_nonce: u64,
    }

    impl Initiator {
        fn connect(responder: &mut NoiseResponder<u8>, suite: CipherSuite) -> Result<Self> {
            let mut handshake = Builder::new(suite.name().parse()?).build_initiator()?;
            let mut buf = vec![0u8; 65535];

            let len = handshake.write_message(&[], &mut buf)?;
            let start = Frame::HandshakeStart(HandshakeStart {
                ciphersuite: suite,
                noise_frame: buf.get(..len).unwrap_or_default().to_vec(),
            });

            let Received::Reply(reply) = responder.receive(0, &start.to_cbor()?)? else {
                bail!("no handshake response");
            };
            let Frame::HandshakeFinish(finish) = Frame::from_cbor(&reply)? else {
                bail!("not a handshake finish");
            };
            handshake.read_message(&finish, &mut buf)?;

            Ok(Self {
                transport: handshake.into_stateless_transport_mode()?,
                send_nonce: 0,
            })
        }

        fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
            self.send_nonce = self.send_nonce.saturating_add(1);
            let mut buf = vec![0u8; payload.len().saturating_add(16)];
            let len = self.transport.write_message(self.send_nonce, payload, &mut buf)?;
            buf.truncate(len);
            Frame::TransportFrame(TransportFrame {
                payload: ByteBuf::from(buf),
                nonce: self.send_nonce,
            })
            .to_cbor()
        }

        fn open(&self, frame: &[u8]) -> Result<Vec<u8>> {
            let Frame::TransportFrame(frame) = Frame::from_cbor(frame)? else {
                bail!("not a transport frame");
            };
            let mut buf = vec![0u8; frame.payload.len()];
            let len = self.transport.read_message(frame.nonce, &frame.payload, &mut buf)?;
            buf.truncate(len);
            Ok(buf)
        }
    }

    #[test]
    fn round_trip_every_suite() -> Result<()> {
        for suite in [
            CipherSuite::Noise_NN_P256_AESGCM_SHA256,
            CipherSuite::Noise_NN_25519_AESGCM_SHA256,
            CipherSuite::Noise_NN_25519_ChaChaPoly_BLAKE2s,
        ] {
            let mut responder = NoiseResponder::default();
            let mut initiator = Initiator::connect(&mut responder, suite)?;

            let Received::Payload(plain) = responder.receive(0, &initiator.seal(b"ping")?)? else {
                bail!("{}: no payload", suite.name());
            };
            assert_eq!(plain, b"ping");

            let sealed = responder.seal(&0, b"pong")?;
            assert_eq!(initiator.open(&sealed)?, b"pong");
        }
        Ok(())
    }

    #[test]
    fn replayed_frame_is_refused() -> Result<()> {
        let mut responder = NoiseResponder::default();
        let mut initiator = Initiator::connect(&mut responder, CipherSuite::Noise_NN_P256_AESGCM_SHA256)?;

        let frame = initiator.seal(b"once")?;
        responder.receive(0, &frame)?;
        assert!(responder.receive(0, &frame).is_err());
        Ok(())
    }

    #[test]
    fn unknown_session_is_invalidated() -> Result<()> {
        let mut other = NoiseResponder::default();
        let mut initiator = Initiator::connect(&mut other, CipherSuite::Noise_NN_P256_AESGCM_SHA256)?;

        let mut responder = NoiseResponder::default();
        let Received::Reply(reply) = responder.receive(0, &initiator.seal(b"lost")?)? else {
            bail!("expected a reply");
        };
        assert!(matches!(Frame::from_cbor(&reply)?, Frame::CryptoInvalidated));
        Ok(())
    }

    #[test]
    fn wire_format_matches_the_sdk() -> Result<()> {
        //
        // ciborium's encoding of the SDK's types: an externally tagged map, the
        // handshake bytes as an array of integers, the unit variant as text
        //
        let finish = Frame::HandshakeFinish(vec![1, 2]).to_cbor()?;
        assert_eq!(
            finish,
            [
                0xa1, 0x6f, b'H', b'a', b'n', b'd', b's', b'h', b'a', b'k', b'e', b'F', b'i', b'n', b'i', b's', b'h',
                0x82, 0x01, 0x02
            ]
        );

        let invalidated = Frame::CryptoInvalidated.to_cbor()?;
        assert_eq!(invalidated.first(), Some(&0x71)); // text(17)
        Ok(())
    }
}
