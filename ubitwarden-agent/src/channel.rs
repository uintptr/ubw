use std::io::{Read, Write};

use serde::{Serialize, de::DeserializeOwned};
use ubitwarden::error::Result;
use zeroize::Zeroizing;

/// Room for any message we send, a session being the largest. Growing a buffer
/// moves it, which leaves a copy of what was in it behind.
const MESSAGE_CAPACITY: usize = 16 * 1024;

pub trait AgentChannelTrait: Serialize {
    fn write<W>(&self, stream: &mut W) -> Result<()>
    where
        W: Write,
    {
        // Wiped once sent: it can hold a session
        let mut data = Zeroizing::new(Vec::with_capacity(MESSAGE_CAPACITY));
        serde_json::to_writer(&mut *data, self)?;

        let len: u32 = data.len().try_into()?;

        stream.write_all(&len.to_be_bytes())?;
        stream.write_all(&data)?;
        stream.flush()?;

        Ok(())
    }

    fn read<D, R>(stream: &mut R) -> Result<D>
    where
        D: DeserializeOwned,
        R: Read,
    {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf)?;

        let len: usize = u32::from_be_bytes(len_buf).try_into()?;

        let mut buf = Zeroizing::new(vec![0u8; len]);

        stream.read_exact(&mut buf)?;

        let req: D = serde_json::from_slice(&buf)?;

        Ok(req)
    }
}
