//! 在 YAML 语法树的值位置展开环境变量，并按目标字段类型读取完整占位符

use anyhow::{Context, Result, bail, ensure};
use serde::{
    Deserializer,
    de::{self, DeserializeOwned, IntoDeserializer, Visitor, value},
    forward_to_deserialize_any,
};
use serde_yaml_ng::Value;
use std::{env, path::Path};

const MAX_EXPANDED_BYTES: usize = 1024 * 1024;

/// 映射键保留原始 YAML 语义，所有待展开的值共用 1 MiB 字节预算
pub(super) fn decode<T: DeserializeOwned>(value: Value, path: &Path) -> Result<T> {
    let mut budget = MAX_EXPANDED_BYTES;
    let node = Node::prepare(value, &mut budget)
        .with_context(|| format!("YAML 环境变量展开失败 {}", path.display()))?;
    T::deserialize(node).map_err(|_| anyhow::anyhow!("YAML 配置字段或类型无效 {}", path.display()))
}

enum Node {
    Value(Value),
    Text { value: String, complete: bool },
    Sequence(Vec<Node>),
    Mapping(Vec<(Node, Node)>),
}

impl Node {
    fn prepare(value: Value, budget: &mut usize) -> Result<Self> {
        match value {
            Value::Sequence(items) => items
                .into_iter()
                .map(|item| Self::prepare(item, budget))
                .collect::<Result<Vec<_>>>()
                .map(Self::Sequence),
            Value::Mapping(entries) => entries
                .into_iter()
                .map(|(key, value)| Ok((Self::Value(key), Self::prepare(value, budget)?)))
                .collect::<Result<Vec<_>>>()
                .map(Self::Mapping),
            Value::String(text) if text.contains('$') => expand(&text, budget),
            value => Ok(Self::Value(value)),
        }
    }
}

fn expand(input: &str, budget: &mut usize) -> Result<Node> {
    let mut output = String::new();
    let mut remaining = input;
    let mut complete = false;
    while let Some(offset) = remaining.find('$') {
        append(&mut output, &remaining[..offset], budget)?;
        let tail = &remaining[offset + 1..];
        if let Some(escaped) = tail.strip_prefix('$') {
            append(&mut output, "$", budget)?;
            remaining = escaped;
            continue;
        }
        let Some(expression) = tail.strip_prefix('{') else {
            append(&mut output, "$", budget)?;
            remaining = tail;
            continue;
        };
        let (expression, suffix) = expression
            .split_once('}')
            .context("环境变量占位符缺少结束大括号")?;
        // 仅整个值恰好为单个占位符时，才允许反序列化为数字或布尔值
        complete = remaining.len() == input.len() && offset == 0 && suffix.is_empty();
        let (name, fallback) = match expression.split_once(":-") {
            Some((name, fallback)) => (name, Some(fallback)),
            None => (expression, None),
        };
        let value = environment(name, fallback)?;
        append(&mut output, &value, budget)?;
        remaining = suffix;
    }
    append(&mut output, remaining, budget)?;
    Ok(Node::Text {
        value: output,
        complete,
    })
}

fn environment(name: &str, fallback: Option<&str>) -> Result<String> {
    let mut bytes = name.bytes();
    ensure!(
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "环境变量名无效"
    );
    match env::var(name) {
        Ok(value) if value.is_empty() => Ok(fallback.map_or(value, str::to_owned)),
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => fallback
            .map(str::to_owned)
            .with_context(|| format!("未设置环境变量 {name}")),
        Err(env::VarError::NotUnicode(_)) => bail!("环境变量 {name} 必须为 UTF-8"),
    }
}

fn append(target: &mut String, value: &str, budget: &mut usize) -> Result<()> {
    *budget = budget
        .checked_sub(value.len())
        .context("环境变量展开结果超过 1 MiB")?;
    target.push_str(value);
    Ok(())
}

impl<'de> IntoDeserializer<'de, value::Error> for Node {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

macro_rules! typed_scalars {
    ($($deserialize:ident => $kind:ty => $visit:ident),+ $(,)?) => {$(
        fn $deserialize<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Text { value, complete: true } => {
                    let parsed = value.parse::<$kind>()
                        .map_err(|_| <Self::Error as de::Error>::custom("环境变量值类型无效"))?;
                    visitor.$visit(parsed)
                }
                other => other.deserialize_any(visitor),
            }
        }
    )+};
}

impl<'de> Deserializer<'de> for Node {
    type Error = value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Value(value) => value.deserialize_any(visitor).map_err(de::Error::custom),
            Self::Text { value, .. } => visitor.visit_string(value),
            Self::Sequence(items) => {
                visitor.visit_seq(value::SeqDeserializer::new(items.into_iter()))
            }
            Self::Mapping(entries) => {
                visitor.visit_map(value::MapDeserializer::new(entries.into_iter()))
            }
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Value(Value::Null) => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::Value(value) => value
                .deserialize_enum(name, variants, visitor)
                .map_err(de::Error::custom),
            Self::Text { value, .. } => visitor.visit_enum(value.into_deserializer()),
            other => other.deserialize_any(visitor),
        }
    }

    typed_scalars! {
        deserialize_bool => bool => visit_bool,
        deserialize_i8 => i8 => visit_i8,
        deserialize_i16 => i16 => visit_i16,
        deserialize_i32 => i32 => visit_i32,
        deserialize_i64 => i64 => visit_i64,
        deserialize_i128 => i128 => visit_i128,
        deserialize_u8 => u8 => visit_u8,
        deserialize_u16 => u16 => visit_u16,
        deserialize_u32 => u32 => visit_u32,
        deserialize_u64 => u64 => visit_u64,
        deserialize_u128 => u128 => visit_u128,
        deserialize_f32 => f32 => visit_f32,
        deserialize_f64 => f64 => visit_f64,
    }

    forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct
        identifier ignored_any
    }
}
