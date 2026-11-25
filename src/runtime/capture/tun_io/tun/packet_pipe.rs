//! Raw IP packets carried over a byte-stream pipe from a privileged adapter
//! owner. Each packet is preceded by its length as a big-endian `u16`; a
//! zero length is invalid, so a stream that desynchronizes fails closed.

use std::io;

pub(crate) const HEADER_LEN: usize = 2;

pub(crate) fn header(packet: &[u8]) -> io::Result<[u8; HEADER_LEN]> {
    let length = u16::try_from(packet.len())
        .ok()
        .filter(|length| *length != 0)
        .ok_or_else(|| invalid("packet pipe frame length is out of range"))?;
    Ok(length.to_be_bytes())
}

/// Reassembles frames from arbitrary stream reads. A complete frame is
/// returned before more bytes are read, which bounds the buffer to one read
/// plus one partial frame.
#[derive(Debug, Default)]
pub(crate) struct FrameReader {
    buffer: Vec<u8>,
    start: usize,
}

impl FrameReader {
    /// Copies the next complete frame into `packet`.
    pub(crate) fn next_frame(&mut self, packet: &mut [u8]) -> io::Result<Option<usize>> {
        let available = &self.buffer[self.start..];
        let Some(length) = available.get(..HEADER_LEN) else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if length == 0 {
            return Err(invalid("packet pipe frame is empty"));
        }
        if length > packet.len() {
            return Err(invalid("packet pipe frame exceeds the read buffer"));
        }
        let Some(frame) = available.get(HEADER_LEN..HEADER_LEN + length) else {
            return Ok(None);
        };
        packet[..length].copy_from_slice(frame);
        self.start += HEADER_LEN + length;
        if self.start == self.buffer.len() {
            self.buffer.clear();
            self.start = 0;
        }
        Ok(Some(length))
    }

    pub(crate) fn has_frame(&self) -> bool {
        let available = &self.buffer[self.start..];
        available.get(..HEADER_LEN).is_some_and(|length| {
            available.len() >= HEADER_LEN + usize::from(u16::from_be_bytes([length[0], length[1]]))
        })
    }

    /// Appends bytes from one stream read, compacting consumed frames first.
    pub(crate) fn fill(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        const READ_CHUNK: usize = 64 * 1024;
        if self.start != 0 {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        let used = self.buffer.len();
        self.buffer.resize(used + READ_CHUNK, 0);
        let result = read(&mut self.buffer[used..]);
        let read = *result.as_ref().unwrap_or(&0);
        self.buffer.truncate(used + read);
        result
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The application end of the adapter owner's pipe.
#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct PacketPipe {
    pipe: tokio::net::windows::named_pipe::NamedPipeClient,
    reader: std::sync::Mutex<FrameReader>,
}

#[cfg(windows)]
impl PacketPipe {
    /// Adopts an overlapped client handle. Must run inside a Tokio runtime,
    /// whose reactor then owns the handle's completion port registration.
    pub(crate) fn adopt(handle: std::os::windows::io::OwnedHandle) -> io::Result<Self> {
        use std::os::windows::io::IntoRawHandle;
        // SAFETY: the handle is owned and transferred to the pipe, which
        // closes it on drop.
        let pipe = unsafe {
            tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(
                handle.into_raw_handle(),
            )
        }?;
        Ok(Self {
            pipe,
            reader: std::sync::Mutex::new(FrameReader::default()),
        })
    }

    fn reader(&self) -> std::sync::MutexGuard<'_, FrameReader> {
        self.reader
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) async fn readable(&self) -> io::Result<()> {
        if self.reader().has_frame() {
            return Ok(());
        }
        self.pipe.readable().await
    }

    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.pipe.writable().await
    }

    /// Returns one packet, or `WouldBlock` once buffered frames are drained
    /// and the pipe has no more bytes. End of stream reads as zero.
    pub(crate) fn read_frame(&self, packet: &mut [u8]) -> io::Result<usize> {
        let mut reader = self.reader();
        loop {
            if let Some(length) = reader.next_frame(packet)? {
                return Ok(length);
            }
            if reader.fill(|buffer| self.pipe.try_read(buffer))? == 0 {
                return Ok(0);
            }
        }
    }

    /// Queues one whole frame; the pipe accepts a write only when none is
    /// outstanding, so a frame is never split between two writes.
    pub(crate) fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        let header = header(packet)?;
        let mut frame = Vec::with_capacity(HEADER_LEN + packet.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(packet);
        let written = self.pipe.try_write(&frame)?;
        if written != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "short packet pipe write: wrote {written} of {} bytes",
                    frame.len()
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(packets: &[&[u8]]) -> Vec<u8> {
        packets
            .iter()
            .flat_map(|packet| {
                header(packet)
                    .unwrap()
                    .into_iter()
                    .chain(packet.iter().copied())
            })
            .collect()
    }

    #[test]
    fn frames_survive_arbitrary_read_boundaries() {
        let packets: [&[u8]; 3] = [&[0x45, 1, 2], &[0x60; 300], &[0x45]];
        let bytes = stream(&packets);
        for chunk in [1, 2, 3, 7, bytes.len()] {
            let mut reader = FrameReader::default();
            let mut offset = 0;
            let mut received = Vec::new();
            let mut packet = [0; 1500];
            while received.len() < packets.len() {
                if let Some(length) = reader.next_frame(&mut packet).unwrap() {
                    received.push(packet[..length].to_vec());
                    continue;
                }
                let end = (offset + chunk).min(bytes.len());
                reader
                    .fill(|buffer| {
                        buffer[..end - offset].copy_from_slice(&bytes[offset..end]);
                        Ok(end - offset)
                    })
                    .unwrap();
                offset = end;
            }
            assert_eq!(received, packets.map(<[u8]>::to_vec));
            assert!(!reader.has_frame());
        }
    }

    #[test]
    fn invalid_lengths_fail_closed() {
        assert!(header(&[]).is_err());
        assert!(header(&vec![0; 65_536]).is_err());
        let mut reader = FrameReader::default();
        reader
            .fill(|buffer| {
                buffer[..2].copy_from_slice(&[0, 0]);
                Ok(2)
            })
            .unwrap();
        assert!(reader.next_frame(&mut [0; 16]).is_err());
        let mut reader = FrameReader::default();
        reader
            .fill(|buffer| {
                buffer[..2].copy_from_slice(&[0, 32]);
                Ok(2)
            })
            .unwrap();
        assert!(reader.next_frame(&mut [0; 16]).is_err());
    }

    #[test]
    fn failed_reads_keep_buffered_bytes() {
        let mut reader = FrameReader::default();
        reader
            .fill(|buffer| {
                buffer[..3].copy_from_slice(&[0, 2, 0x45]);
                Ok(3)
            })
            .unwrap();
        assert!(
            reader
                .fill(|_| Err(io::ErrorKind::WouldBlock.into()))
                .is_err()
        );
        reader
            .fill(|buffer| {
                buffer[0] = 0x46;
                Ok(1)
            })
            .unwrap();
        let mut packet = [0; 4];
        assert_eq!(reader.next_frame(&mut packet).unwrap(), Some(2));
        assert_eq!(&packet[..2], &[0x45, 0x46]);
    }
}
