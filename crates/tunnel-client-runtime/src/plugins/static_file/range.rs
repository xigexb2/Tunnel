//! 解析有界字节范围并按需读取范围正文

use axum::body::{Body, Bytes};
use futures_util::stream;
use std::{collections::VecDeque, io};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
};
use uuid::Uuid;

const MAX_RANGES: usize = 16;
const CHUNK_SIZE: u64 = 32 * 1024;

#[derive(Clone, Copy)]
pub(super) struct ByteRange {
    pub(super) start: u64,
    end: u64,
}

impl ByteRange {
    pub(super) fn len(self) -> u64 {
        self.end - self.start + 1
    }

    pub(super) fn content_range(self, total: u64) -> String {
        format!("bytes {}-{}/{total}", self.start, self.end)
    }
}

pub(super) enum Selection {
    Full,
    Partial(Vec<ByteRange>),
    Unsatisfiable,
}

impl Selection {
    pub(super) fn parse(value: &str, size: u64) -> Self {
        let Some((unit, list)) = value.split_once('=') else {
            return Self::Full;
        };
        if !unit.eq_ignore_ascii_case("bytes") {
            return Self::Full;
        }
        let mut result = Vec::new();
        let mut length = 0u64;
        for (index, item) in list.split(',').enumerate() {
            if index == MAX_RANGES {
                return Self::Full;
            }
            let Ok(range) = parse_item(item.trim(), size) else {
                return Self::Unsatisfiable;
            };
            if let Some(range) = range {
                length = length.saturating_add(range.len());
                result.push(range);
            }
        }
        if result.is_empty() {
            Self::Unsatisfiable
        } else if length > size {
            // 忽略高重复度的范围集合，避免响应放大
            Self::Full
        } else {
            Self::Partial(result)
        }
    }
}

fn parse_item(value: &str, size: u64) -> Result<Option<ByteRange>, ()> {
    let (first, last) = value.split_once('-').ok_or(())?;
    if first.is_empty() {
        let suffix = decimal(last)?;
        return Ok((size != 0 && suffix != 0).then(|| ByteRange {
            start: size.saturating_sub(suffix),
            end: size - 1,
        }));
    }
    let start = decimal(first)?;
    let end = if last.is_empty() {
        None
    } else {
        Some(decimal(last)?)
    };
    if let Some(end) = end
        && end < start
    {
        return Err(());
    }
    Ok((start < size).then(|| ByteRange {
        start,
        end: end.unwrap_or(size - 1).min(size - 1),
    }))
}

fn decimal(value: &str) -> Result<u64, ()> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    // 数字语法已经验证。超长偏移超过任何文件，终点和后缀仍按实际文件长度裁剪。
    Ok(value.parse().unwrap_or(u64::MAX))
}

pub(super) struct Multipart {
    file: File,
    parts: VecDeque<(Bytes, ByteRange)>,
    remaining: u64,
    tail: Option<Bytes>,
    pub(super) length: u64,
    pub(super) content_type: String,
}

impl Multipart {
    pub(super) fn new(file: File, selected: Vec<ByteRange>, size: u64, mime: &str) -> Option<Self> {
        let boundary = Uuid::new_v4().simple().to_string();
        let content_type = format!("multipart/byteranges; boundary={boundary}");
        let tail = Bytes::from(format!("\r\n--{boundary}--\r\n"));
        let mut length = tail.len() as u64;
        let mut parts = VecDeque::with_capacity(selected.len());
        for (index, range) in selected.into_iter().enumerate() {
            let next = if index == 0 { "" } else { "\r\n" };
            let header = Bytes::from(format!(
                "{next}--{boundary}\r\nContent-Type: {mime}\r\nContent-Range: {}\r\n\r\n",
                range.content_range(size)
            ));
            length = length
                .checked_add(header.len() as u64)?
                .checked_add(range.len())?;
            parts.push_back((header, range));
        }
        Some(Self {
            file,
            parts,
            remaining: 0,
            tail: Some(tail),
            length,
            content_type,
        })
    }

    pub(super) fn into_body(self) -> Body {
        Body::from_stream(stream::try_unfold(self, |mut state| async move {
            let next = state.next().await?;
            Ok::<_, io::Error>(next.map(|bytes| (bytes, state)))
        }))
    }

    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if self.remaining != 0 {
            let mut chunk = vec![0; self.remaining.min(CHUNK_SIZE) as usize];
            let read = self.file.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "静态文件在传输期间缩短",
                ));
            }
            self.remaining -= read as u64;
            chunk.truncate(read);
            return Ok(Some(Bytes::from(chunk)));
        }
        if let Some((header, range)) = self.parts.pop_front() {
            self.file.seek(SeekFrom::Start(range.start)).await?;
            self.remaining = range.len();
            return Ok(Some(header));
        }
        Ok(self.tail.take())
    }
}
