//! 隧道控制和认证消息使用有界的 MessagePack 编码。

use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};

pub mod envelope;

pub mod message;

const MAX_DEPTH: usize = 32;

/// 将一条消息编码为拥有独立缓冲区的 MessagePack，结果超过帧上限时返回错误
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    // 命名字段支持带标签枚举与可省略字段，地址类型统一采用规范串值。
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut payload)
                .with_struct_map()
                .with_human_readable(),
        )
        .context("编码 MessagePack 隧道消息")?;
    ensure!(payload.len() <= crate::MAX_FRAME, "隧道消息过大");
    Ok(payload)
}

/// 从有限字节和嵌套深度的载荷解出一条完整消息，拒绝尾随数据
pub fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    ensure!(payload.len() <= crate::MAX_FRAME, "隧道消息过大");
    let mut decoder = rmp_serde::Deserializer::new(payload).with_human_readable();
    decoder.set_max_depth(MAX_DEPTH);
    let value = T::deserialize(&mut decoder).context("解码 MessagePack 隧道消息")?;
    ensure!(decoder.get_ref().is_empty(), "隧道消息存在尾随数据");
    Ok(value)
}

/// 证书和签名使用 MessagePack 二进制字段，避免逐个编码字节。
pub(crate) mod byte_vec {
    use serde::{
        Deserialize, Deserializer, Serializer,
        de::{SeqAccess, Visitor, value::SeqAccessDeserializer},
    };
    use std::fmt;

    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<u8>, D::Error> {
        decoder.deserialize_byte_buf(Bytes)
    }

    struct Bytes;

    impl<'de> Visitor<'de> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("字节串")
        }

        fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
            Ok(value.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
            Vec::deserialize(SeqAccessDeserializer::new(sequence))
        }
    }
}
