//! Xigexb Tunnel Protocol v1 的数据面帧

use anyhow::{Result, bail, ensure};

/// 单个 TCP 帧的最大业务字节数
pub const MAX_TCP: usize = 16 * 1024;
/// 单个 UDP 帧的最大业务字节数
pub const MAX_UDP: usize = 65_507;

/// 借用业务缓冲区表示字节流、单向关闭或独立数据报，允许空 UDP 负载
#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Tcp(&'a [u8]),
    HalfClose,
    Datagram(&'a [u8]),
}

impl Frame<'_> {
    /// 分配并编码完整消息，调用方须保证负载符合相应帧类型的长度约束
    pub fn encode(&self) -> Vec<u8> {
        let (tag, bytes) = match self {
            Self::Tcp(bytes) => (1, *bytes),
            Self::HalfClose => (2, &[][..]),
            Self::Datagram(bytes) => (3, *bytes),
        };
        let mut message = Vec::with_capacity(bytes.len() + 1);
        message.push(tag);
        message.extend_from_slice(bytes);
        message
    }

    /// 校验类型和负载长度后借用输入切片，半关闭帧不能携带数据
    pub fn decode(bytes: &[u8]) -> Result<Frame<'_>> {
        let Some((tag, body)) = bytes.split_first() else {
            bail!("空数据帧");
        };
        match *tag {
            1 => {
                ensure!(
                    !body.is_empty() && body.len() <= MAX_TCP,
                    "TCP 数据长度无效"
                );
                Ok(Frame::Tcp(body))
            }
            2 => {
                ensure!(body.is_empty(), "半关闭帧不得有负载");
                Ok(Frame::HalfClose)
            }
            3 => {
                ensure!(body.len() <= MAX_UDP, "UDP 数据报超长");
                Ok(Frame::Datagram(body))
            }
            _ => bail!("未知数据帧类型"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_vectors_distinguish_empty_udp_and_tcp_half_close() {
        assert_eq!(Frame::decode(&[2]).unwrap(), Frame::HalfClose);
        assert_eq!(Frame::decode(&[3]).unwrap(), Frame::Datagram(&[]));
        assert_eq!(Frame::Tcp(b"abc").encode(), b"\x01abc");
        assert_eq!(Frame::decode(b"\x01abc").unwrap(), Frame::Tcp(b"abc"));
    }

    #[test]
    fn refuses_bad_type_and_lengths() {
        for bytes in [&[][..], &[0][..], &[1][..], &[2, 0][..]] {
            assert!(Frame::decode(bytes).is_err());
        }
        let oversize = Frame::Datagram(&vec![0; MAX_UDP + 1]).encode();
        assert!(Frame::decode(&oversize).is_err());
    }
}
