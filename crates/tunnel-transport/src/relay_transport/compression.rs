//! 在已协商的工作通道上，按业务帧独立压缩并限制解包资源。

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::io;
use tokio_tungstenite::tungstenite::Bytes;
use tunnel_protocol::frame::{Frame, MAX_UDP};

const COMPRESSED: u8 = 4;
const HEADER: usize = 3;
const MIN_FRAME: usize = 256;
const MAX_RATIO: usize = 128;

pub(crate) fn encode(original: Bytes) -> Bytes {
    // 控制报文和半关闭帧保留原编码，压缩器不跨帧共享字典。
    if original.len() < MIN_FRAME
        || !matches!(
            Frame::decode(&original),
            Ok(Frame::Tcp(_) | Frame::Datagram(_))
        )
    {
        return original;
    }
    let mut output = vec![0; original.len() - 1];
    let mut compressor = Compress::new(Compression::fast(), false);
    let status = compressor.compress(&original, &mut output[HEADER..], FlushCompress::Finish);
    let encoded = compressor.total_out() as usize;
    if !matches!(status, Ok(Status::StreamEnd))
        || original.len() > encoded.saturating_mul(MAX_RATIO)
        || compressor.total_in() as usize != original.len()
    {
        return original;
    }
    output[0] = COMPRESSED;
    output[1..HEADER].copy_from_slice(&(original.len() as u16).to_be_bytes());
    output.truncate(HEADER + encoded);
    output.into()
}

pub(crate) fn decode(bytes: Bytes, enabled: bool) -> io::Result<Bytes> {
    if bytes.first() != Some(&COMPRESSED) {
        return Ok(bytes);
    }
    if !enabled || bytes.len() <= HEADER {
        return Err(invalid_frame());
    }
    let expected = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
    let payload = &bytes[HEADER..];
    if !(MIN_FRAME..=MAX_UDP + 1).contains(&expected)
        || expected <= bytes.len()
        || expected > payload.len().saturating_mul(MAX_RATIO)
    {
        return Err(invalid_frame());
    }
    // 多留一字节供解码器消费结束标记，同时检测任何超过声明长度的输出。
    let mut output = vec![0; expected + 1];
    let mut decoder = Decompress::new(false);
    let status = decoder
        .decompress(payload, &mut output, FlushDecompress::Finish)
        .map_err(|_| invalid_frame())?;
    if status != Status::StreamEnd
        || decoder.total_out() as usize != expected
        || decoder.total_in() as usize != payload.len()
    {
        return Err(invalid_frame());
    }
    output.truncate(expected);
    if !matches!(
        Frame::decode(&output),
        Ok(Frame::Tcp(_) | Frame::Datagram(_))
    ) {
        return Err(invalid_frame());
    }
    Ok(output.into())
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "压缩工作帧超限或编码无效")
}
