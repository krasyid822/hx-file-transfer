use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAGIC: [u8; 4] = *b"LXFR";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 10;
pub const MAX_PAYLOAD_LEN: u32 = 4_194_304;
pub const DEFAULT_CHUNK_SIZE: u32 = 524_288;

pub const WORKER_AUTH_LEN: usize = 49;
pub const DATA_CHUNK_HEADER_LEN: usize = 12;
pub const SEGMENT_COMPLETE_LEN: usize = 37;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid magic bytes: {0:02X?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported protocol version: 0x{0:02X}")]
    UnsupportedVersion(u8),

    #[error("unknown message type: 0x{0:02X}")]
    UnknownMessageType(u8),

    #[error("payload length {0} exceeds maximum {MAX_PAYLOAD_LEN}")]
    PayloadTooLarge(u32),

    #[error("invalid payload length: expected {expected}, got {actual}")]
    InvalidPayloadLength { expected: usize, actual: usize },

    #[error("json serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Hello = 0x01,
    HelloAck = 0x02,
    TransferOffer = 0x03,
    TransferAccept = 0x04,
    WorkerAuth = 0x05,
    DataChunk = 0x06,
    SegmentComplete = 0x07,
    TransferAck = 0x08,
    Error = 0xFF,
}

impl TryFrom<u8> for MessageType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::HelloAck),
            0x03 => Ok(Self::TransferOffer),
            0x04 => Ok(Self::TransferAccept),
            0x05 => Ok(Self::WorkerAuth),
            0x06 => Ok(Self::DataChunk),
            0x07 => Ok(Self::SegmentComplete),
            0x08 => Ok(Self::TransferAck),
            0xFF => Ok(Self::Error),
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub msg_type: MessageType,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn new(msg_type: MessageType, payload_len: u32) -> Result<Self, ProtocolError> {
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            msg_type,
            payload_len,
        })
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = PROTOCOL_VERSION;
        buf[5] = self.msg_type as u8;
        buf[6..10].copy_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8; HEADER_LEN]) -> Result<Self, ProtocolError> {
        let magic: [u8; 4] = [buf[0], buf[1], buf[2], buf[3]];
        if magic != MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }
        let version = buf[4];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let msg_type = MessageType::try_from(buf[5])?;
        let payload_len = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            msg_type,
            payload_len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloPayload {
    pub device_id: String,
    pub device_name: String,
    pub max_streams: u8,
    pub chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAckPayload {
    pub accepted: bool,
    pub session_token: String,
    pub agreed_streams: u8,
    pub agreed_chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub file_id: u32,
    pub relative_path: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOfferPayload {
    pub transfer_id: String,
    pub mode: String,
    pub total_bytes: u64,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentAssignment {
    pub file_id: u32,
    pub worker_index: u8,
    pub start_offset: u64,
    pub end_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAcceptPayload {
    pub transfer_id: String,
    pub accepted: bool,
    pub segments: Vec<SegmentAssignment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAckPayload {
    pub transfer_id: String,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerAuthPayload {
    pub session_token: [u8; 32],
    pub transfer_id: [u8; 16],
    pub worker_index: u8,
}

impl WorkerAuthPayload {
    pub fn encode(&self) -> [u8; WORKER_AUTH_LEN] {
        let mut buf = [0u8; WORKER_AUTH_LEN];
        buf[0..32].copy_from_slice(&self.session_token);
        buf[32..48].copy_from_slice(&self.transfer_id);
        buf[48] = self.worker_index;
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() != WORKER_AUTH_LEN {
            return Err(ProtocolError::InvalidPayloadLength {
                expected: WORKER_AUTH_LEN,
                actual: buf.len(),
            });
        }
        let mut session_token = [0u8; 32];
        session_token.copy_from_slice(&buf[0..32]);
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&buf[32..48]);
        let worker_index = buf[48];
        Ok(Self {
            session_token,
            transfer_id,
            worker_index,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataChunkHeader {
    pub file_id: u32,
    pub byte_offset: u64,
}

impl DataChunkHeader {
    pub fn encode(&self) -> [u8; DATA_CHUNK_HEADER_LEN] {
        let mut buf = [0u8; DATA_CHUNK_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.file_id.to_be_bytes());
        buf[4..12].copy_from_slice(&self.byte_offset.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < DATA_CHUNK_HEADER_LEN {
            return Err(ProtocolError::InvalidPayloadLength {
                expected: DATA_CHUNK_HEADER_LEN,
                actual: buf.len(),
            });
        }
        let file_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let byte_offset = u64::from_be_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]);
        Ok(Self {
            file_id,
            byte_offset,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChunkPayload {
    pub file_id: u32,
    pub byte_offset: u64,
    pub data: Vec<u8>,
}

impl DataChunkPayload {
    /// Encodes a complete `DATA_CHUNK` frame (10-byte header + 12-byte chunk header + data)
    /// into `out` without extra heap allocations when `out` has sufficient capacity.
    pub fn encode_frame_into(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let payload_len = u32::try_from(DATA_CHUNK_HEADER_LEN + self.data.len())
            .map_err(|_| ProtocolError::PayloadTooLarge(u32::MAX))?;
        let frame_header = FrameHeader::new(MessageType::DataChunk, payload_len)?;
        let chunk_header = DataChunkHeader {
            file_id: self.file_id,
            byte_offset: self.byte_offset,
        };

        out.clear();
        out.reserve(HEADER_LEN + DATA_CHUNK_HEADER_LEN + self.data.len());
        out.extend_from_slice(&frame_header.encode());
        out.extend_from_slice(&chunk_header.encode());
        out.extend_from_slice(&self.data);
        Ok(())
    }

    pub fn decode_payload(buf: &[u8]) -> Result<Self, ProtocolError> {
        let header = DataChunkHeader::decode(buf)?;
        Ok(Self {
            file_id: header.file_id,
            byte_offset: header.byte_offset,
            data: buf[DATA_CHUNK_HEADER_LEN..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentCompletePayload {
    pub file_id: u32,
    pub worker_index: u8,
    pub sha256: [u8; 32],
}

impl SegmentCompletePayload {
    pub fn encode(&self) -> [u8; SEGMENT_COMPLETE_LEN] {
        let mut buf = [0u8; SEGMENT_COMPLETE_LEN];
        buf[0..4].copy_from_slice(&self.file_id.to_be_bytes());
        buf[4] = self.worker_index;
        buf[5..37].copy_from_slice(&self.sha256);
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() != SEGMENT_COMPLETE_LEN {
            return Err(ProtocolError::InvalidPayloadLength {
                expected: SEGMENT_COMPLETE_LEN,
                actual: buf.len(),
            });
        }
        let file_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let worker_index = buf[4];
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&buf[5..37]);
        Ok(Self {
            file_id,
            worker_index,
            sha256,
        })
    }
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<MessageType, ProtocolError> {
    let mut header_buf = [0u8; HEADER_LEN];
    reader.read_exact(&mut header_buf).await?;
    let header = FrameHeader::decode(&header_buf)?;
    let len = header.payload_len as usize;
    buf.resize(len, 0);
    if len > 0 {
        reader.read_exact(buf).await?;
    }
    Ok(header.msg_type)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: MessageType,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| ProtocolError::PayloadTooLarge(u32::MAX))?;
    let header = FrameHeader::new(msg_type, payload_len)?;
    writer.write_all(&header.encode()).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_a_hello_header() {
        let expected: [u8; 10] = [0x4C, 0x58, 0x46, 0x52, 0x01, 0x01, 0x00, 0x00, 0x00, 0x0C];
        let header = FrameHeader::new(MessageType::Hello, 12).expect("valid header");
        assert_eq!(header.encode(), expected);

        let decoded = FrameHeader::decode(&expected).expect("valid decode");
        assert_eq!(decoded, header);
    }

    #[test]
    fn vector_b_data_chunk_frame() {
        let expected: [u8; 26] = [
            0x4C, 0x58, 0x46, 0x52, // Magic "LXFR"
            0x01, // Version 1
            0x06, // DATA_CHUNK
            0x00, 0x00, 0x00, 0x10, // Payload length: 16
            0x00, 0x00, 0x00, 0x01, // file_id: 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, // byte_offset: 524288
            0xDE, 0xAD, 0xBE, 0xEF, // raw_data
        ];

        let chunk = DataChunkPayload {
            file_id: 1,
            byte_offset: 524_288,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let mut frame = Vec::new();
        chunk.encode_frame_into(&mut frame).expect("encode frame");
        assert_eq!(frame.as_slice(), &expected);

        let header_buf: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().expect("header slice");
        let header = FrameHeader::decode(&header_buf).expect("decode header");
        assert_eq!(header.msg_type, MessageType::DataChunk);
        assert_eq!(header.payload_len, 16);

        let decoded = DataChunkPayload::decode_payload(&frame[HEADER_LEN..]).expect("decode chunk");
        assert_eq!(decoded, chunk);
    }

    #[test]
    fn vector_c_segment_complete_frame() {
        let mut expected = vec![
            0x4C, 0x58, 0x46, 0x52, // Magic "LXFR"
            0x01, // Version 1
            0x07, // SEGMENT_COMPLETE
            0x00, 0x00, 0x00, 0x25, // Payload length: 37
            0x00, 0x00, 0x00, 0x01, // file_id: 1
            0x02, // worker_index: 2
        ];
        expected.extend_from_slice(&[0xAA; 32]);
        assert_eq!(expected.len(), 47);

        let payload = SegmentCompletePayload {
            file_id: 1,
            worker_index: 2,
            sha256: [0xAA; 32],
        };
        let header = FrameHeader::new(MessageType::SegmentComplete, SEGMENT_COMPLETE_LEN as u32)
            .expect("valid header");
        let mut frame = Vec::with_capacity(47);
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(&payload.encode());
        assert_eq!(frame, expected);

        let header_buf: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().expect("header slice");
        let decoded_header = FrameHeader::decode(&header_buf).expect("decode header");
        assert_eq!(decoded_header.msg_type, MessageType::SegmentComplete);
        assert_eq!(decoded_header.payload_len, 37);

        let decoded_payload =
            SegmentCompletePayload::decode(&frame[HEADER_LEN..]).expect("decode segment complete");
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn worker_auth_round_trip() {
        let auth = WorkerAuthPayload {
            session_token: [0x11; 32],
            transfer_id: [0x22; 16],
            worker_index: 3,
        };
        let encoded = auth.encode();
        assert_eq!(encoded.len(), WORKER_AUTH_LEN);
        let decoded = WorkerAuthPayload::decode(&encoded).expect("decode worker auth");
        assert_eq!(decoded, auth);
    }

    #[test]
    fn json_payloads_round_trip() {
        let hello = HelloPayload {
            device_id: "uuid-v4".to_string(),
            device_name: "Lenovo-IdeaPad-Linux".to_string(),
            max_streams: 4,
            chunk_size: DEFAULT_CHUNK_SIZE,
        };
        let bytes = serde_json::to_vec(&hello).expect("serialize hello");
        let decoded: HelloPayload = serde_json::from_slice(&bytes).expect("deserialize hello");
        assert_eq!(decoded, hello);

        let err = ErrorPayload {
            code: "SEGMENT_HASH_MISMATCH".to_string(),
            message: "SHA-256 mismatch".to_string(),
        };
        let err_bytes = serde_json::to_vec(&err).expect("serialize error");
        let err_decoded: ErrorPayload =
            serde_json::from_slice(&err_bytes).expect("deserialize error");
        assert_eq!(err_decoded, err);
    }

    #[test]
    fn header_validation_errors() {
        let bad_magic = [0x00, 0x58, 0x46, 0x52, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert!(matches!(
            FrameHeader::decode(&bad_magic),
            Err(ProtocolError::InvalidMagic(_))
        ));

        let bad_version = [0x4C, 0x58, 0x46, 0x52, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert!(matches!(
            FrameHeader::decode(&bad_version),
            Err(ProtocolError::UnsupportedVersion(0x02))
        ));

        let bad_type = [0x4C, 0x58, 0x46, 0x52, 0x01, 0x99, 0x00, 0x00, 0x00, 0x00];
        assert!(matches!(
            FrameHeader::decode(&bad_type),
            Err(ProtocolError::UnknownMessageType(0x99))
        ));

        let too_large = [0x4C, 0x58, 0x46, 0x52, 0x01, 0x01, 0x00, 0x40, 0x00, 0x01];
        assert!(matches!(
            FrameHeader::decode(&too_large),
            Err(ProtocolError::PayloadTooLarge(4_194_305))
        ));
    }

    #[tokio::test]
    async fn async_read_write_frame_round_trip() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let payload = b"hello-lxfr";
        write_frame(&mut writer, MessageType::Hello, payload)
            .await
            .expect("write frame");

        let mut buf = Vec::new();
        let msg_type = read_frame(&mut reader, &mut buf).await.expect("read frame");
        assert_eq!(msg_type, MessageType::Hello);
        assert_eq!(buf.as_slice(), payload);
    }
}
