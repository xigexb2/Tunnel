//! 校验上传格式和尺寸，对外使用固定的 MIME 类型。

use super::svg;
use crate::ApiError;
use axum::{body::Bytes, http::StatusCode};
use data_encoding::BASE64;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::Cursor;

const MAX_IMAGE_BYTES: usize = 250 * 1024;
pub(super) const MAX_BASE64_BYTES: usize = MAX_IMAGE_BYTES.div_ceil(3) * 4;
const PNG_SIGNATURE: [u8; 8] = *b"\x89PNG\r\n\x1a\n";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    Svg,
    Png,
    Ico,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    format: Format,
    #[serde(serialize_with = "encode", deserialize_with = "decode")]
    data: Bytes,
}

fn encode<S: Serializer>(data: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&BASE64.encode(data))
}

fn decode<'de, D: Deserializer<'de>>(input: D) -> Result<Bytes, D::Error> {
    let data = String::deserialize(input)?;
    if data.is_empty() || data.len() > MAX_BASE64_BYTES {
        return Err(serde::de::Error::custom(
            "图片须为 250 KiB 以内的 Base64 数据",
        ));
    }
    let bytes = BASE64
        .decode(data.as_bytes())
        .map_err(serde::de::Error::custom)?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(serde::de::Error::custom("图片超过 250 KiB"));
    }
    Ok(Bytes::from(bytes))
}

impl Image {
    pub(super) fn validate(&self, favicon: bool) -> Result<(), ApiError> {
        let problem = match (favicon, self.format) {
            (false, Format::Svg) if svg::valid(&self.data) => return Ok(()),
            (false, Format::Png) if png_size(&self.data, 1024).is_some() => return Ok(()),
            (true, Format::Ico) if valid_ico(&self.data).is_some() => return Ok(()),
            (false, Format::Svg) => "SVG 不符合静态图标格式或包含外部引用",
            (false, Format::Png) => "请上传宽高均不超过 1024 像素的有效 PNG",
            (true, Format::Ico) => "请上传有效的 ICO 文件",
            (true, _) => "浏览器图标只支持 ICO",
            (false, _) => "网站标志只支持 SVG 和 PNG",
        };
        Err(ApiError(StatusCode::BAD_REQUEST, problem))
    }

    pub(super) fn mime(&self) -> &'static str {
        match self.format {
            Format::Svg => "image/svg+xml",
            Format::Png => "image/png",
            Format::Ico => "image/x-icon",
        }
    }

    pub(super) fn body(&self) -> Bytes {
        self.data.clone()
    }
}

fn png_size(data: &[u8], max_side: u32) -> Option<(u32, u32)> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(data),
        png::Limits {
            bytes: 12 * 1024 * 1024,
        },
    );
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder.read_info().ok()?;
    let png::Info {
        width,
        height,
        animation_control,
        ..
    } = reader.info();
    let (width, height) = (*width, *height);
    if width > max_side || height > max_side || animation_control.is_some() {
        return None;
    }
    let mut pixels = vec![0; reader.output_buffer_size()?];
    reader.next_frame(&mut pixels).ok()?;
    reader.finish().ok()?;
    Some((width, height))
}

fn valid_ico(data: &[u8]) -> Option<()> {
    if !data.starts_with(b"\0\0\x01\0") {
        return None;
    }
    let count = usize::from(read_u16(data, 4)?);
    if !(1..=32).contains(&count) {
        return None;
    }
    let table_end = 6 + count * 16;
    let (entries, _) = data.get(6..table_end)?.as_chunks::<16>();
    for entry in entries {
        let dimension = |value: u8| if value == 0 { 256 } else { u32::from(value) };
        let (width, height) = (dimension(entry[0]), dimension(entry[1]));
        let offset = read_u32(entry, 12)? as usize;
        let length = read_u32(entry, 8)? as usize;
        if offset < table_end || entry[3] != 0 {
            return None;
        }
        let frame = data.get(offset..offset.checked_add(length)?)?;
        if frame.starts_with(&PNG_SIGNATURE) {
            if png_size(frame, 256)? != (width, height) {
                return None;
            }
        } else {
            valid_bitmap(frame, width, height)?;
        }
    }
    Some(())
}

fn valid_bitmap(frame: &[u8], width: u32, height: u32) -> Option<()> {
    let header = read_u32(frame, 0)? as usize;
    if !matches!(header, 40 | 52 | 56 | 108 | 124)
        || read_u32(frame, 4)? != width
        || read_u32(frame, 8)? != height * 2
        || read_u16(frame, 12)? != 1
    {
        return None;
    }
    let bits = usize::from(read_u16(frame, 14)?);
    if !matches!(bits, 1 | 4 | 8 | 16 | 24 | 32) {
        return None;
    }
    let masks = match read_u32(frame, 16)? {
        0 => 0,
        3 if matches!(bits, 16 | 32) => usize::from(header == 40) * 12,
        _ => return None,
    };
    let palette = read_u32(frame, 32)? as usize;
    let palette = match (bits, palette) {
        (1 | 4 | 8, 0) => 1 << bits,
        (1 | 4 | 8, total) if total <= 1 << bits => total,
        (_, 0) => 0,
        _ => return None,
    };
    let stride = |bits: usize| (width as usize * bits).div_ceil(32) * 4;
    // 32 位图可以只使用像素的 alpha 通道。
    let rows = (stride(bits) + if bits == 32 { 0 } else { stride(1) }) * height as usize;
    frame.get(..header + masks + palette * 4 + rows)?;
    Some(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
