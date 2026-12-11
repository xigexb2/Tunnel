//! FRP 业务流的可选 AES-CFB 与 Snappy 分帧。

use super::BoxStream;
use anyhow::Result;
use snap::{read::FrameDecoder, write::FrameEncoder};
use std::io::{self, Cursor, Read, Write};
use tokio::io::{join, split};
use tokio_util::{
    bytes::{Buf, Bytes, BytesMut},
    codec::{Decoder, Encoder, FramedRead, FramedWrite},
    io::{SinkWriter, StreamReader},
};

const SNAPPY_IDENTIFIER: &[u8] = b"\xff\x06\x00\x00sNaPpY";
const MAX_SNAPPY_CHUNK: usize = 65_536;

pub(in crate::run::frp) fn wrap_payload(
    stream: BoxStream,
    key: &[u8],
    encryption: bool,
    compression: bool,
) -> Result<BoxStream> {
    let stream: BoxStream = if encryption {
        Box::new(tunnel_frp::legacy_cfb(stream, key)?)
    } else {
        stream
    };
    if !compression {
        return Ok(stream);
    }
    let (read, write) = split(stream);
    let read = StreamReader::new(FramedRead::new(read, SnappyRead::default()));
    let write = SinkWriter::new(FramedWrite::new(
        write,
        SnappyWrite(FrameEncoder::new(Vec::new())),
    ));
    Ok(Box::new(join(read, write)))
}

#[derive(Default)]
struct SnappyRead {
    started: bool,
    skip: usize,
}

impl Decoder for SnappyRead {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, source: &mut BytesMut) -> io::Result<Option<Bytes>> {
        loop {
            let skipped = self.skip.min(source.len());
            source.advance(skipped);
            self.skip -= skipped;
            if source.len() < 4 {
                return Ok(None);
            }
            let kind = source[0];
            let size = u32::from_le_bytes([source[1], source[2], source[3], 0]) as usize;
            if !self.started && kind != 0xff {
                return Err(invalid("Snappy 缺少流标识"));
            }
            if (0x80..0xff).contains(&kind) {
                source.advance(4);
                self.skip = size;
                continue;
            }
            if kind == 0xff {
                if size != SNAPPY_IDENTIFIER.len() - 4 {
                    return Err(invalid("Snappy 流标识长度无效"));
                }
                if source.len() < size + 4 {
                    return Ok(None);
                }
                if source.split_to(size + 4).as_ref() != SNAPPY_IDENTIFIER {
                    return Err(invalid("Snappy 流标识无效"));
                }
                self.started = true;
                continue;
            }
            if !matches!(kind, 0 | 1) || !(4..=MAX_SNAPPY_CHUNK + 4).contains(&size) {
                return Err(invalid("Snappy 数据块类型或长度无效"));
            }
            if source.len() < size + 4 {
                return Ok(None);
            }
            let chunk = source.split_to(size + 4);
            if kind == 0 && snap::raw::decompress_len(&chunk[8..])? > MAX_SNAPPY_CHUNK {
                return Err(invalid("Snappy 数据块解压长度无效"));
            }
            // 交给标准帧解码器验证 CRC。单个数据块有独立的压缩内容和校验和。
            let mut output = Vec::new();
            FrameDecoder::new(Read::chain(SNAPPY_IDENTIFIER, Cursor::new(chunk)))
                .read_to_end(&mut output)?;
            if !output.is_empty() {
                return Ok(Some(Bytes::from(output)));
            }
        }
    }

    fn decode_eof(&mut self, source: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let output = self.decode(source)?;
        if output.is_none() && (!source.is_empty() || self.skip != 0) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Snappy 数据块不完整",
            ));
        }
        Ok(output)
    }
}

struct SnappyWrite(FrameEncoder<Vec<u8>>);

impl Encoder<&[u8]> for SnappyWrite {
    type Error = io::Error;

    fn encode(&mut self, bytes: &[u8], target: &mut BytesMut) -> io::Result<()> {
        self.0.write_all(bytes)?;
        self.0.flush()?;
        target.extend_from_slice(self.0.get_ref());
        self.0.get_mut().clear();
        Ok(())
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
