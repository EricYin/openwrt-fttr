//! Experimental V152 ordinary TSP framing. Segmented and batch frames are not
//! understood; this codec must not be used as evidence of K155 RPC support.

use std::io::{self, Read, Write};

const MAGIC: u32 = 0x2022_1118;
const VERSION: u32 = 1;
const HEADER_LEN: usize = 48;
const RPC_HEADER_LEN: usize = 28;
// A local resource bound, not a protocol maximum.
const MAX_PAYLOAD: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub device: u32,
    pub service: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Notify = 1,
    Request = 2,
    Response = 3,
}

#[derive(Clone, Copy)]
pub struct Header {
    pub format: u32,
    pub sequence: u32,
    pub source: Address,
    pub destination: Address,
    pub kind: Kind,
}

// Payloads can contain credentials or identifiers: deliberately no Debug.
#[derive(Clone)]
pub struct Frame {
    pub header: Header,
    pub payload: Vec<u8>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn parse_header(raw: &[u8]) -> io::Result<(Header, usize)> {
    if word(raw, 0) != MAGIC || word(raw, 4) != VERSION {
        return Err(invalid("invalid TSP magic or version"));
    }
    let kind = match word(raw, 32) {
        1 => Kind::Notify,
        2 => Kind::Request,
        3 => Kind::Response,
        _ => return Err(invalid("unsupported TSP message kind")),
    };
    let length = word(raw, 36) as usize;
    // K155's address notification has total=0 even with a nonempty body.
    // Requests and responses still require matching ordinary-frame lengths.
    let total = word(raw, 44) as usize;
    if length > MAX_PAYLOAD
        || word(raw, 40) != 0
        || (total != length && !(matches!(kind, Kind::Notify) && total == 0))
    {
        return Err(invalid("unsupported TSP length or segmentation"));
    }
    if matches!(kind, Kind::Request | Kind::Response) && length < RPC_HEADER_LEN {
        return Err(invalid("truncated RPC header"));
    }
    Ok((
        Header {
            format: word(raw, 8),
            sequence: word(raw, 12),
            source: Address {
                device: word(raw, 16),
                service: word(raw, 20),
            },
            destination: Address {
                device: word(raw, 24),
                service: word(raw, 28),
            },
            kind,
        },
        length,
    ))
}

/// Incremental TSP frame reader that preserves partial header and payload bytes
/// across `WouldBlock` and `TimedOut` retries so frame boundaries are never lost.
#[derive(Default)]
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    fn try_take_frame(&mut self) -> io::Result<Option<Frame>> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let (header, length) = parse_header(&self.buf[..HEADER_LEN])?;
        let total = HEADER_LEN + length;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[HEADER_LEN..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(Frame { header, payload }))
    }

    /// Read the next complete frame from `reader`, buffering partial bytes on
    /// transient `WouldBlock`/`TimedOut` errors without discarding alignment.
    pub fn read_frame(&mut self, reader: &mut impl Read) -> io::Result<Frame> {
        let mut scratch = [0u8; 4096];
        loop {
            if let Some(frame) = self.try_take_frame()? {
                return Ok(frame);
            }
            let max_needed = if self.buf.len() >= HEADER_LEN {
                let (_, length) = parse_header(&self.buf[..HEADER_LEN])?;
                (HEADER_LEN + length).saturating_sub(self.buf.len())
            } else {
                HEADER_LEN - self.buf.len()
            };
            let to_read = max_needed.clamp(1, scratch.len());
            match reader.read(&mut scratch[..to_read]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading TSP frame",
                    ));
                }
                Ok(n) => {
                    if self.buf.len() + n > HEADER_LEN + MAX_PAYLOAD {
                        return Err(invalid("frame exceeds local buffer bound"));
                    }
                    self.buf.extend_from_slice(&scratch[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

impl Frame {
    /// Read one ordinary, unsegmented frame without retaining partial state on timeout.
    /// Callers retrying across `WouldBlock`/`TimedOut` must use [`FrameReader`].
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        FrameReader::new().read_frame(reader)
    }

    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        let length = self.payload.len();
        if length > MAX_PAYLOAD
            || (matches!(self.header.kind, Kind::Request | Kind::Response)
                && length < RPC_HEADER_LEN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TSP payload length",
            ));
        }
        let mut raw = [0; HEADER_LEN];
        put(&mut raw, 0, MAGIC);
        put(&mut raw, 4, VERSION);
        put(&mut raw, 8, self.header.format);
        put(&mut raw, 12, self.header.sequence);
        put(&mut raw, 16, self.header.source.device);
        put(&mut raw, 20, self.header.source.service);
        put(&mut raw, 24, self.header.destination.device);
        put(&mut raw, 28, self.header.destination.service);
        put(&mut raw, 32, self.header.kind as u32);
        put(&mut raw, 36, length as u32);
        put(&mut raw, 44, length as u32);
        writer.write_all(&raw)?;
        writer.write_all(&self.payload)
    }
}

/// Build a remote XML request. Packed input length is separate from the XML
/// wire length; field meanings are specific to the V152 ordinary request path.
pub fn xml_request_payload(
    mask: u32,
    rpc_id: u32,
    action: u32,
    caller: u32,
    packed_len: u32,
    reply_capacity: u32,
    xml: &[u8],
) -> io::Result<Vec<u8>> {
    if xml.contains(&0) || xml.len() >= MAX_PAYLOAD - RPC_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid XML payload",
        ));
    }
    let mut payload = vec![0; RPC_HEADER_LEN];
    for (offset, value) in [
        (4, mask),
        (8, rpc_id),
        (12, action),
        (16, caller),
        (20, packed_len),
        (24, reply_capacity),
    ] {
        put(&mut payload, offset, value);
    }
    payload.extend_from_slice(xml);
    payload.push(0);
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ByteReader<'a>(&'a [u8]);

    impl Read for ByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self.0.len().min(buf.len()).min(1);
            buf[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }

    #[test]
    fn ordinary_frame_round_trip_and_lengths() {
        let payload =
            xml_request_payload(1, 0x4760_350e, 0xf953_1430, 1, 545, 332, b"<Example/>").unwrap();
        let frame = Frame {
            header: Header {
                format: 1,
                sequence: 42,
                source: Address {
                    device: 1,
                    service: 1,
                },
                destination: Address {
                    device: 2,
                    service: 3,
                },
                kind: Kind::Request,
            },
            payload,
        };
        let mut wire = Vec::new();
        frame.write_to(&mut wire).unwrap();
        assert_eq!(&wire[..4], &[0x18, 0x11, 0x22, 0x20]);
        assert_eq!(word(&wire, 36) as usize, wire.len() - HEADER_LEN);
        assert_eq!(word(&wire, HEADER_LEN + 20), 545);
        let decoded = Frame::read_from(&mut ByteReader(&wire)).unwrap();
        assert!(decoded.header.kind == Kind::Request);
        assert_eq!(decoded.header.sequence, 42);
        assert!(decoded.header.destination == frame.header.destination);
        assert_eq!(decoded.payload, frame.payload);
        assert_eq!(decoded.payload.last(), Some(&0));
    }

    #[test]
    fn rejects_truncation_segmentation_and_oversize() {
        let frame = Frame {
            header: Header {
                format: 1,
                sequence: 0,
                source: Address {
                    device: 0,
                    service: 0,
                },
                destination: Address {
                    device: 0,
                    service: 0,
                },
                kind: Kind::Request,
            },
            payload: vec![0; RPC_HEADER_LEN],
        };
        let mut wire = Vec::new();
        frame.write_to(&mut wire).unwrap();
        assert!(Frame::read_from(&mut &wire[..wire.len() - 1]).is_err());
        let mut segmented = wire.clone();
        put(&mut segmented, 40, 1);
        assert!(Frame::read_from(&mut &segmented[..]).is_err());
        let mut oversized = wire.clone();
        put(&mut oversized, 36, MAX_PAYLOAD as u32 + 1);
        assert!(Frame::read_from(&mut &oversized[..]).is_err());
        let mut batch = wire;
        put(&mut batch, 32, 4);
        assert!(Frame::read_from(&mut &batch[..]).is_err());
        assert!(xml_request_payload(0, 0, 0, 0, 0, 0, b"x\0y").is_err());
    }

    #[test]
    fn accepts_k155_notification_with_zero_total() {
        let frame = Frame {
            header: Header {
                format: 0,
                sequence: 1,
                source: Address {
                    device: 1,
                    service: 1,
                },
                destination: Address {
                    device: 2,
                    service: 1,
                },
                kind: Kind::Notify,
            },
            payload: vec![0; 168],
        };
        let mut wire = Vec::new();
        frame.write_to(&mut wire).unwrap();
        put(&mut wire, 44, 0);
        assert_eq!(Frame::read_from(&mut &wire[..]).unwrap().payload.len(), 168);
        put(&mut wire, 32, 2);
        assert!(Frame::read_from(&mut &wire[..]).is_err());
    }

    struct TimeoutReader<'a> {
        data: &'a [u8],
        steps: Vec<Result<usize, io::ErrorKind>>,
        idx: usize,
    }

    impl Read for TimeoutReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let action = self.steps.get(self.idx).cloned().unwrap_or(Ok(buf.len()));
            self.idx += 1;
            match action {
                Err(kind) => Err(io::Error::new(kind, "transient timeout")),
                Ok(limit) => {
                    let n = self.data.len().min(buf.len()).min(limit);
                    buf[..n].copy_from_slice(&self.data[..n]);
                    self.data = &self.data[n..];
                    Ok(n)
                }
            }
        }
    }

    #[test]
    fn incremental_reader_preserves_frame_boundary_across_timeouts() {
        let p1 = xml_request_payload(1, 0x4760_350e, 0x1111_2222, 1, 0, 100, b"<One/>").unwrap();
        let f1 = Frame {
            header: Header {
                format: 1,
                sequence: 10,
                source: Address {
                    device: 1,
                    service: 1,
                },
                destination: Address {
                    device: 2,
                    service: 3,
                },
                kind: Kind::Request,
            },
            payload: p1,
        };
        let p2 = xml_request_payload(0, 0x4760_350e, 0x3333_4444, 1, 0, 100, b"<Two/>").unwrap();
        let f2 = Frame {
            header: Header {
                format: 1,
                sequence: 11,
                source: Address {
                    device: 2,
                    service: 3,
                },
                destination: Address {
                    device: 1,
                    service: 1,
                },
                kind: Kind::Response,
            },
            payload: p2,
        };
        let mut wire = Vec::new();
        f1.write_to(&mut wire).unwrap();
        f2.write_to(&mut wire).unwrap();

        let mut reader = TimeoutReader {
            data: &wire,
            // Split mid-header (12 bytes -> TimedOut -> rest of header) and mid-payload (10 bytes -> TimedOut -> rest)
            steps: vec![
                Ok(12),
                Err(io::ErrorKind::TimedOut),
                Ok(36),
                Ok(10),
                Err(io::ErrorKind::WouldBlock),
                Ok(wire.len()),
            ],
            idx: 0,
        };
        let mut frame_reader = FrameReader::new();
        assert_eq!(
            frame_reader
                .read_frame(&mut reader)
                .err()
                .expect("timeout")
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            frame_reader
                .read_frame(&mut reader)
                .err()
                .expect("would block")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let decoded1 = frame_reader.read_frame(&mut reader).unwrap();
        assert_eq!(decoded1.header.sequence, 10);
        assert_eq!(decoded1.payload, f1.payload);
        let decoded2 = frame_reader.read_frame(&mut reader).unwrap();
        assert_eq!(decoded2.header.sequence, 11);
        assert_eq!(decoded2.payload, f2.payload);
    }
}
