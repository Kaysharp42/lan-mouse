use input_event::{Event as InputEvent, KeyboardEvent, PointerEvent};
use num_enum::{IntoPrimitive, TryFromPrimitive, TryFromPrimitiveError};
use paste::paste;
use std::{
    fmt::{Debug, Display, Formatter},
    mem::size_of,
};
use thiserror::Error;

/// defines the maximum size an encoded event can take up
/// this is currently the pointer motion event
/// type: u8, time: u32, dx: f64, dy: f64
pub const MAX_EVENT_SIZE: usize = size_of::<u8>() + size_of::<u32>() + 2 * size_of::<f64>();

/// payload bytes per [`ClipboardChunk`]. Keeps the encrypted datagram
/// well below the 1200 byte DTLS MTU so it is never IP-fragmented.
pub const CLIPBOARD_CHUNK_SIZE: usize = 1024;

/// type: u8, transfer id: u32, total length: u32, offset: u32
pub const CLIPBOARD_CHUNK_HEADER_SIZE: usize = size_of::<u8>() + 3 * size_of::<u32>();

/// maximum size of (UTF-8 encoded) clipboard contents shared between devices
pub const MAX_CLIPBOARD_SIZE: usize = 1 << 20;

/// size of the largest datagram any [`Message`] can take up
pub const MAX_MESSAGE_SIZE: usize = CLIPBOARD_CHUNK_HEADER_SIZE + CLIPBOARD_CHUNK_SIZE;

/// error type for protocol violations
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// event type does not exist
    #[error("invalid event id: `{0}`")]
    InvalidEventId(#[from] TryFromPrimitiveError<EventType>),
    /// position type does not exist
    #[error("invalid event id: `{0}`")]
    InvalidPosition(#[from] TryFromPrimitiveError<Position>),
    /// message is shorter than its type requires
    #[error("message truncated")]
    Truncated,
    /// the message is a [`ClipboardChunk`], not a [`ProtoEvent`]
    #[error("not a fixed size event")]
    NotAnEvent,
    /// clipboard chunk with inconsistent length / offset
    #[error("invalid clipboard chunk")]
    InvalidClipboardChunk,
}

/// Position of a client
#[derive(Clone, Copy, Debug, TryFromPrimitive, IntoPrimitive)]
#[repr(u8)]
pub enum Position {
    Left,
    Right,
    Top,
    Bottom,
}

impl Display for Position {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let pos = match self {
            Position::Left => "left",
            Position::Right => "right",
            Position::Top => "top",
            Position::Bottom => "bottom",
        };
        write!(f, "{pos}")
    }
}

/// main lan-mouse protocol event type
#[derive(Clone, Copy, Debug)]
pub enum ProtoEvent {
    /// notify a client that the cursor entered its region at the given position
    /// [`ProtoEvent::Ack`] with the same serial is used for synchronization between devices
    Enter(Position),
    /// notify a client that the cursor left its region
    /// [`ProtoEvent::Ack`] with the same serial is used for synchronization between devices
    Leave(u32),
    /// acknowledge of an [`ProtoEvent::Enter`] or [`ProtoEvent::Leave`] event
    Ack(u32),
    /// Input event
    Input(InputEvent),
    /// Ping event for tracking unresponsive clients.
    /// A client has to respond with [`ProtoEvent::Pong`].
    Ping,
    /// Response to [`ProtoEvent::Ping`], true if emulation is enabled / available
    Pong(bool),
    /// Build identification for the sending peer. Sent by the
    /// connect side once after the connection authenticates, and
    /// echoed back by the listen side in reply, so each end can
    /// display the peer's build hash and warn (soft) on mismatch.
    /// `commit` is the 8-byte ASCII short commit hash from
    /// `shadow_rs`'s `SHORT_COMMIT`. Old peers that don't
    /// recognize the event type silently skip it per the
    /// forward-compat handling in the receive loop.
    Hello { commit: [u8; 8] },
    /// Ask the peer for its clipboard text. A peer with clipboard
    /// sharing enabled answers with [`ClipboardChunk`]s over the same
    /// connection. Sending this request also signals that the sender
    /// can receive chunks, so old peers (which drop the connection on
    /// datagrams larger than [`MAX_EVENT_SIZE`]) are never sent any.
    ClipboardRequest,
}

impl Display for ProtoEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoEvent::Enter(s) => write!(f, "Enter({s})"),
            ProtoEvent::Leave(s) => write!(f, "Leave({s})"),
            ProtoEvent::Ack(s) => write!(f, "Ack({s})"),
            ProtoEvent::Input(e) => write!(f, "{e}"),
            ProtoEvent::Ping => write!(f, "ping"),
            ProtoEvent::Pong(alive) => {
                write!(
                    f,
                    "pong: {}",
                    if *alive { "alive" } else { "not available" }
                )
            }
            ProtoEvent::Hello { commit } => {
                let s = std::str::from_utf8(commit).unwrap_or("????????");
                write!(f, "Hello({s})")
            }
            ProtoEvent::ClipboardRequest => write!(f, "clipboard request"),
        }
    }
}

#[derive(TryFromPrimitive, IntoPrimitive)]
#[repr(u8)]
pub enum EventType {
    PointerMotion,
    PointerButton,
    PointerAxis,
    PointerAxisValue120,
    KeyboardKey,
    KeyboardModifiers,
    Ping,
    Pong,
    Enter,
    Leave,
    Ack,
    Hello,
    ClipboardRequest,
    ClipboardChunk,
}

impl ProtoEvent {
    fn event_type(&self) -> EventType {
        match self {
            ProtoEvent::Input(e) => match e {
                InputEvent::Pointer(p) => match p {
                    PointerEvent::Motion { .. } => EventType::PointerMotion,
                    PointerEvent::Button { .. } => EventType::PointerButton,
                    PointerEvent::Axis { .. } => EventType::PointerAxis,
                    PointerEvent::AxisDiscrete120 { .. } => EventType::PointerAxisValue120,
                },
                InputEvent::Keyboard(k) => match k {
                    KeyboardEvent::Key { .. } => EventType::KeyboardKey,
                    KeyboardEvent::Modifiers { .. } => EventType::KeyboardModifiers,
                },
            },
            ProtoEvent::Ping => EventType::Ping,
            ProtoEvent::Pong(_) => EventType::Pong,
            ProtoEvent::Enter(_) => EventType::Enter,
            ProtoEvent::Leave(_) => EventType::Leave,
            ProtoEvent::Ack(_) => EventType::Ack,
            ProtoEvent::Hello { .. } => EventType::Hello,
            ProtoEvent::ClipboardRequest => EventType::ClipboardRequest,
        }
    }
}

impl TryFrom<[u8; MAX_EVENT_SIZE]> for ProtoEvent {
    type Error = ProtocolError;

    fn try_from(buf: [u8; MAX_EVENT_SIZE]) -> Result<Self, Self::Error> {
        let mut buf = &buf[..];
        let event_type = decode_u8(&mut buf)?;
        match EventType::try_from(event_type)? {
            EventType::PointerMotion => {
                Ok(Self::Input(InputEvent::Pointer(PointerEvent::Motion {
                    time: decode_u32(&mut buf)?,
                    dx: decode_f64(&mut buf)?,
                    dy: decode_f64(&mut buf)?,
                })))
            }
            EventType::PointerButton => {
                Ok(Self::Input(InputEvent::Pointer(PointerEvent::Button {
                    time: decode_u32(&mut buf)?,
                    button: decode_u32(&mut buf)?,
                    state: decode_u32(&mut buf)?,
                })))
            }
            EventType::PointerAxis => Ok(Self::Input(InputEvent::Pointer(PointerEvent::Axis {
                time: decode_u32(&mut buf)?,
                axis: decode_u8(&mut buf)?,
                value: decode_f64(&mut buf)?,
            }))),
            EventType::PointerAxisValue120 => Ok(Self::Input(InputEvent::Pointer(
                PointerEvent::AxisDiscrete120 {
                    axis: decode_u8(&mut buf)?,
                    value: decode_i32(&mut buf)?,
                },
            ))),
            EventType::KeyboardKey => Ok(Self::Input(InputEvent::Keyboard(KeyboardEvent::Key {
                time: decode_u32(&mut buf)?,
                key: decode_u32(&mut buf)?,
                state: decode_u8(&mut buf)?,
            }))),
            EventType::KeyboardModifiers => Ok(Self::Input(InputEvent::Keyboard(
                KeyboardEvent::Modifiers {
                    depressed: decode_u32(&mut buf)?,
                    latched: decode_u32(&mut buf)?,
                    locked: decode_u32(&mut buf)?,
                    group: decode_u32(&mut buf)?,
                },
            ))),
            EventType::Ping => Ok(Self::Ping),
            EventType::Pong => Ok(Self::Pong(decode_u8(&mut buf)? != 0)),
            EventType::Enter => Ok(Self::Enter(decode_u8(&mut buf)?.try_into()?)),
            EventType::Leave => Ok(Self::Leave(decode_u32(&mut buf)?)),
            EventType::Ack => Ok(Self::Ack(decode_u32(&mut buf)?)),
            EventType::Hello => {
                let mut commit = [0u8; 8];
                for b in commit.iter_mut() {
                    *b = decode_u8(&mut buf)?;
                }
                Ok(Self::Hello { commit })
            }
            EventType::ClipboardRequest => Ok(Self::ClipboardRequest),
            EventType::ClipboardChunk => Err(ProtocolError::NotAnEvent),
        }
    }
}

impl From<ProtoEvent> for ([u8; MAX_EVENT_SIZE], usize) {
    fn from(event: ProtoEvent) -> Self {
        let mut buf = [0u8; MAX_EVENT_SIZE];
        let mut len = 0usize;
        {
            let mut buf = &mut buf[..];
            let buf = &mut buf;
            let len = &mut len;
            encode_u8(buf, len, event.event_type() as u8);
            match event {
                ProtoEvent::Input(event) => match event {
                    InputEvent::Pointer(p) => match p {
                        PointerEvent::Motion { time, dx, dy } => {
                            encode_u32(buf, len, time);
                            encode_f64(buf, len, dx);
                            encode_f64(buf, len, dy);
                        }
                        PointerEvent::Button {
                            time,
                            button,
                            state,
                        } => {
                            encode_u32(buf, len, time);
                            encode_u32(buf, len, button);
                            encode_u32(buf, len, state);
                        }
                        PointerEvent::Axis { time, axis, value } => {
                            encode_u32(buf, len, time);
                            encode_u8(buf, len, axis);
                            encode_f64(buf, len, value);
                        }
                        PointerEvent::AxisDiscrete120 { axis, value } => {
                            encode_u8(buf, len, axis);
                            encode_i32(buf, len, value);
                        }
                    },
                    InputEvent::Keyboard(k) => match k {
                        KeyboardEvent::Key { time, key, state } => {
                            encode_u32(buf, len, time);
                            encode_u32(buf, len, key);
                            encode_u8(buf, len, state);
                        }
                        KeyboardEvent::Modifiers {
                            depressed,
                            latched,
                            locked,
                            group,
                        } => {
                            encode_u32(buf, len, depressed);
                            encode_u32(buf, len, latched);
                            encode_u32(buf, len, locked);
                            encode_u32(buf, len, group);
                        }
                    },
                },
                ProtoEvent::Ping => {}
                ProtoEvent::Pong(alive) => encode_u8(buf, len, alive as u8),
                ProtoEvent::Enter(pos) => encode_u8(buf, len, pos as u8),
                ProtoEvent::Leave(serial) => encode_u32(buf, len, serial),
                ProtoEvent::Ack(serial) => encode_u32(buf, len, serial),
                ProtoEvent::Hello { commit } => {
                    for b in commit.iter() {
                        encode_u8(buf, len, *b);
                    }
                }
                ProtoEvent::ClipboardRequest => {}
            }
        }
        (buf, len)
    }
}

/// One piece of the peer's clipboard text, sent in reply to
/// [`ProtoEvent::ClipboardRequest`]. Unlike [`ProtoEvent`]s, chunks have
/// a variable size of up to [`MAX_MESSAGE_SIZE`] bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardChunk {
    /// identifies the chunks belonging to the same clipboard contents
    pub transfer_id: u32,
    /// length of the complete contents in bytes
    pub total_len: u32,
    /// position of `data` within the complete contents
    pub offset: u32,
    pub data: Vec<u8>,
}

impl ClipboardChunk {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CLIPBOARD_CHUNK_HEADER_SIZE + self.data.len());
        buf.push(EventType::ClipboardChunk.into());
        buf.extend_from_slice(&self.transfer_id.to_be_bytes());
        buf.extend_from_slice(&self.total_len.to_be_bytes());
        buf.extend_from_slice(&self.offset.to_be_bytes());
        buf.extend_from_slice(&self.data);
        buf
    }

    /// decode a chunk; `buf` includes the leading type byte
    fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < CLIPBOARD_CHUNK_HEADER_SIZE {
            return Err(ProtocolError::Truncated);
        }
        let mut header = &buf[1..CLIPBOARD_CHUNK_HEADER_SIZE];
        Ok(Self {
            transfer_id: decode_u32(&mut header)?,
            total_len: decode_u32(&mut header)?,
            offset: decode_u32(&mut header)?,
            data: buf[CLIPBOARD_CHUNK_HEADER_SIZE..].to_vec(),
        })
    }
}

/// Split `data` into [`ClipboardChunk`]s.
/// `data` must not be longer than [`MAX_CLIPBOARD_SIZE`].
pub fn clipboard_chunks(
    transfer_id: u32,
    data: &[u8],
) -> impl Iterator<Item = ClipboardChunk> + '_ {
    assert!(data.len() <= MAX_CLIPBOARD_SIZE);
    let total_len = data.len() as u32;
    data.chunks(CLIPBOARD_CHUNK_SIZE)
        .enumerate()
        .map(move |(i, data)| ClipboardChunk {
            transfer_id,
            total_len,
            offset: (i * CLIPBOARD_CHUNK_SIZE) as u32,
            data: data.to_vec(),
        })
}

/// any message that can be received over a lan-mouse connection
#[derive(Clone, Debug)]
pub enum Message {
    Event(ProtoEvent),
    ClipboardChunk(ClipboardChunk),
}

impl TryFrom<&[u8]> for Message {
    type Error = ProtocolError;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        let Some(&event_type) = buf.first() else {
            return Err(ProtocolError::Truncated);
        };
        if event_type == u8::from(EventType::ClipboardChunk) {
            return Ok(Message::ClipboardChunk(ClipboardChunk::decode(buf)?));
        }
        // Fixed size events are decoded from a zero padded buffer.
        // Longer datagrams are cut off; they can only be (future)
        // event types we don't know, which fail to decode anyway.
        let mut event = [0u8; MAX_EVENT_SIZE];
        let len = buf.len().min(MAX_EVENT_SIZE);
        event[..len].copy_from_slice(&buf[..len]);
        Ok(Message::Event(event.try_into()?))
    }
}

/// Reassembles the clipboard contents sent by a single peer.
#[derive(Default)]
pub struct ClipboardAssembler {
    transfer: Option<Transfer>,
}

struct Transfer {
    id: u32,
    data: Vec<u8>,
    received: Vec<bool>,
    missing: usize,
}

impl ClipboardAssembler {
    /// Add a chunk. Returns the complete contents once every chunk of a
    /// transfer has arrived. A chunk with a new transfer id discards the
    /// incomplete previous transfer (chunks are sent over UDP and may be lost).
    pub fn push(&mut self, chunk: ClipboardChunk) -> Result<Option<Vec<u8>>, ProtocolError> {
        let total_len = chunk.total_len as usize;
        let offset = chunk.offset as usize;
        if total_len == 0
            || total_len > MAX_CLIPBOARD_SIZE
            || offset >= total_len
            || !offset.is_multiple_of(CLIPBOARD_CHUNK_SIZE)
            || chunk.data.len() != CLIPBOARD_CHUNK_SIZE.min(total_len - offset)
        {
            return Err(ProtocolError::InvalidClipboardChunk);
        }

        let is_new = self
            .transfer
            .as_ref()
            .is_none_or(|t| t.id != chunk.transfer_id || t.data.len() != total_len);
        if is_new {
            let num_chunks = total_len.div_ceil(CLIPBOARD_CHUNK_SIZE);
            self.transfer = Some(Transfer {
                id: chunk.transfer_id,
                data: vec![0; total_len],
                received: vec![false; num_chunks],
                missing: num_chunks,
            });
        }

        let transfer = self.transfer.as_mut().expect("transfer");
        let index = offset / CLIPBOARD_CHUNK_SIZE;
        if !transfer.received[index] {
            transfer.received[index] = true;
            transfer.missing -= 1;
            transfer.data[offset..offset + chunk.data.len()].copy_from_slice(&chunk.data);
        }

        if transfer.missing == 0 {
            Ok(self.transfer.take().map(|t| t.data))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(chunk: &ClipboardChunk) -> ClipboardChunk {
        match Message::try_from(chunk.encode().as_slice()).expect("decode") {
            Message::ClipboardChunk(c) => c,
            Message::Event(e) => panic!("expected chunk, got {e}"),
        }
    }

    #[test]
    fn chunk_fits_in_message() {
        let data = vec![b'x'; CLIPBOARD_CHUNK_SIZE + 1];
        for chunk in clipboard_chunks(1, &data) {
            assert!(chunk.encode().len() <= MAX_MESSAGE_SIZE);
        }
    }

    #[test]
    fn clipboard_roundtrip() {
        let text = "héllo wörld ".repeat(500);
        let mut assembler = ClipboardAssembler::default();
        let chunks: Vec<_> = clipboard_chunks(7, text.as_bytes()).collect();
        assert_eq!(chunks.len(), text.len().div_ceil(CLIPBOARD_CHUNK_SIZE));
        let mut result = None;
        // out of order delivery
        for chunk in chunks.iter().rev() {
            assert!(result.is_none());
            result = assembler.push(roundtrip(chunk)).expect("valid chunk");
        }
        assert_eq!(result.as_deref(), Some(text.as_bytes()));
    }

    #[test]
    fn duplicate_chunk_does_not_complete() {
        let data = vec![1u8; CLIPBOARD_CHUNK_SIZE * 2];
        let chunks: Vec<_> = clipboard_chunks(1, &data).collect();
        let mut assembler = ClipboardAssembler::default();
        assert!(assembler.push(chunks[0].clone()).unwrap().is_none());
        assert!(assembler.push(chunks[0].clone()).unwrap().is_none());
        assert!(assembler.push(chunks[1].clone()).unwrap().is_some());
    }

    #[test]
    fn new_transfer_discards_incomplete() {
        let old = vec![1u8; CLIPBOARD_CHUNK_SIZE * 2];
        let new = b"new".to_vec();
        let mut assembler = ClipboardAssembler::default();
        let first = clipboard_chunks(1, &old).next().unwrap();
        assert!(assembler.push(first).unwrap().is_none());
        let new_chunk = clipboard_chunks(2, &new).next().unwrap();
        assert_eq!(assembler.push(new_chunk).unwrap(), Some(new));
    }

    #[test]
    fn invalid_chunks_rejected() {
        let mut assembler = ClipboardAssembler::default();
        let bad = [
            // empty
            ClipboardChunk {
                transfer_id: 0,
                total_len: 0,
                offset: 0,
                data: vec![],
            },
            // too large
            ClipboardChunk {
                transfer_id: 0,
                total_len: MAX_CLIPBOARD_SIZE as u32 + 1,
                offset: 0,
                data: vec![0; CLIPBOARD_CHUNK_SIZE],
            },
            // data longer than announced
            ClipboardChunk {
                transfer_id: 0,
                total_len: 2,
                offset: 0,
                data: vec![0; 3],
            },
            // misaligned offset
            ClipboardChunk {
                transfer_id: 0,
                total_len: 2048,
                offset: 1,
                data: vec![0; 1024],
            },
            // offset past the end
            ClipboardChunk {
                transfer_id: 0,
                total_len: 2,
                offset: 1024,
                data: vec![0; 1],
            },
        ];
        for chunk in bad {
            assert!(assembler.push(chunk).is_err());
        }
    }

    #[test]
    fn truncated_chunk_rejected() {
        let buf = [u8::from(EventType::ClipboardChunk), 0, 0];
        assert!(Message::try_from(&buf[..]).is_err());
    }

    #[test]
    fn events_still_decode() {
        for event in [
            ProtoEvent::Ping,
            ProtoEvent::Leave(3),
            ProtoEvent::ClipboardRequest,
            ProtoEvent::Hello {
                commit: *b"abcdefgh",
            },
        ] {
            let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = event.into();
            match Message::try_from(&buf[..len]).expect("decode") {
                Message::Event(e) => assert_eq!(e.to_string(), event.to_string()),
                Message::ClipboardChunk(_) => panic!("expected event"),
            }
        }
    }

    #[test]
    fn unknown_long_message_is_an_error() {
        let buf = vec![0xff; MAX_MESSAGE_SIZE];
        assert!(Message::try_from(buf.as_slice()).is_err());
    }
}

macro_rules! decode_impl {
    ($t:ty) => {
        paste! {
            fn [<decode_ $t>](data: &mut &[u8]) -> Result<$t, ProtocolError> {
                let (int_bytes, rest) = data.split_at(size_of::<$t>());
                *data = rest;
                Ok($t::from_be_bytes(int_bytes.try_into().unwrap()))
            }
        }
    };
}

decode_impl!(u8);
decode_impl!(u32);
decode_impl!(i32);
decode_impl!(f64);

macro_rules! encode_impl {
    ($t:ty) => {
        paste! {
            fn [<encode_ $t>](buf: &mut &mut [u8], amt: &mut usize, n: $t) {
                let src = n.to_be_bytes();
                let data = std::mem::take(buf);
                let (int_bytes, rest) = data.split_at_mut(size_of::<$t>());
                int_bytes.copy_from_slice(&src);
                *amt += size_of::<$t>();
                *buf = rest
            }
        }
    };
}

encode_impl!(u8);
encode_impl!(u32);
encode_impl!(i32);
encode_impl!(f64);
