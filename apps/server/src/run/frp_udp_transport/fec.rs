//! 读写 FRP v0.72.0 的 kcp-go 10+3 Reed–Solomon 数据报。
//!
//! 创建时间：2026-12-11T21:01:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::Result;
use reed_solomon_erasure::galois_8::ReedSolomon;
use std::{array, collections::VecDeque};

/// FRP 的 UDP 数据报长度上限，包含 FEC 头。
pub(super) const DATAGRAM_BYTES: usize = 1350;
/// 所有分片共享的序号和类型字段长度。
const FEC_HEADER_BYTES: usize = 6;
/// 数据分片的长度字段包含自身的两个字节。
const SHARD_LENGTH_BYTES: usize = 2;
/// FRP 客户端使用的 KCP 数据报净负载上限。
pub(super) const KCP_PACKET_BYTES: usize = DATAGRAM_BYTES - FEC_HEADER_BYTES - SHARD_LENGTH_BYTES;
/// 单个分片组的数据分片数。
const DATA_SHARDS: usize = 10;
/// 单个分片组的校验分片数。
pub(super) const PARITY_SHARDS: usize = 3;
/// 单个分片组的分片总数。
const SHARDS: usize = DATA_SHARDS + PARITY_SHARDS;
/// kcp-go 将序号限制在可以整除分片总数的范围中。
const SEQUENCE_LIMIT: u32 = (u32::MAX / SHARDS as u32) * SHARDS as u32;
/// 最多保留八组等待乱序分片，其余报文依赖 KCP 重传。
const RECEIVE_GROUPS: usize = 8;
/// kcp-go 的数据分片标记。
const DATA_FLAG: u16 = 0xf1;
/// kcp-go 的校验分片标记。
const PARITY_FLAG: u16 = 0xf2;

/// 已解析且校验长度的 FEC 数据报。
pub(super) struct Packet<'a> {
    group: u32,
    index: usize,
    shard: &'a [u8],
}

impl<'a> Packet<'a> {
    /// 验证序号、分片类型及长度与 FRP 客户端设置一致。
    pub(super) fn parse(datagram: &'a [u8]) -> Option<Self> {
        if !(FEC_HEADER_BYTES + SHARD_LENGTH_BYTES..=DATAGRAM_BYTES).contains(&datagram.len()) {
            return None;
        }
        let sequence = u32::from_le_bytes(datagram[..4].try_into().ok()?);
        if sequence >= SEQUENCE_LIMIT {
            return None;
        }
        let flag = u16::from_le_bytes(datagram[4..6].try_into().ok()?);
        let index = sequence as usize % SHARDS;
        let shard = &datagram[FEC_HEADER_BYTES..];
        if index < DATA_SHARDS {
            if flag != DATA_FLAG || data_payload(shard)?.len() + SHARD_LENGTH_BYTES != shard.len() {
                return None;
            }
        } else if flag != PARITY_FLAG || shard.len() < SHARD_LENGTH_BYTES + ::kcp::KCP_OVERHEAD {
            return None;
        }
        Some(Self {
            group: sequence / SHARDS as u32,
            index,
            shard,
        })
    }

    /// 返回数据分片的 KCP 内容，校验分片没有可直接交付的内容。
    pub(super) fn payload(&self) -> Option<&'a [u8]> {
        if self.index < DATA_SHARDS {
            return data_payload(self.shard);
        }
        None
    }
}

/// 从数据或恢复分片取出 KCP 内容，允许恢复分片包含尾部补零。
fn data_payload(shard: &[u8]) -> Option<&[u8]> {
    let length = u16::from_le_bytes(shard.get(..SHARD_LENGTH_BYTES)?.try_into().ok()?);
    let length = usize::from(length);
    if length < SHARD_LENGTH_BYTES + ::kcp::KCP_OVERHEAD {
        return None;
    }
    shard.get(SHARD_LENGTH_BYTES..length)
}

/// 尚未收齐或已经交付的一组分片。
struct ReceiveGroup {
    sequence: u32,
    shards: Option<[Option<Vec<u8>>; SHARDS]>,
    count: usize,
}

/// 每条 KCP 连接的分片序号、发送校验和接收恢复状态。
pub(super) struct Fec {
    codec: ReedSolomon,
    send_shards: [Vec<u8>; SHARDS],
    send_sequence: u32,
    groups: VecDeque<ReceiveGroup>,
}

impl Fec {
    /// 使用 FRP v0.72.0 固定的数据与校验分片数建立编解码器。
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            codec: ReedSolomon::new(DATA_SHARDS, PARITY_SHARDS)?,
            send_shards: array::from_fn(|_| Vec::new()),
            send_sequence: 0,
            groups: VecDeque::with_capacity(RECEIVE_GROUPS),
        })
    }

    /// 保存分片并在达到门限时交付缺失的数据分片。
    pub(super) fn recover(&mut self, packet: Packet<'_>, mut input: impl FnMut(&[u8])) {
        let index = if let Some(index) = self.groups.iter().position(|g| g.sequence == packet.group)
        {
            index
        } else {
            if self.groups.len() == RECEIVE_GROUPS {
                self.groups.pop_front();
            }
            self.groups.push_back(ReceiveGroup {
                sequence: packet.group,
                shards: Some(array::from_fn(|_| None)),
                count: 0,
            });
            self.groups.len() - 1
        };
        let group = &mut self.groups[index];
        let Some(shards) = group.shards.as_mut() else {
            return;
        };
        if shards[packet.index].is_some() {
            return;
        }
        shards[packet.index] = Some(packet.shard.to_vec());
        group.count += 1;
        if group.count < DATA_SHARDS {
            return;
        }
        let Some(mut shards) = group.shards.take() else {
            return;
        };
        let missing: [bool; DATA_SHARDS] = array::from_fn(|i| shards[i].is_none());
        if missing.iter().all(|&missing| !missing) {
            return;
        }
        // 编码时同组分片会补零，恢复时复用分片中的原始长度字段。
        let maximum = shards.iter().flatten().map(Vec::len).max().unwrap_or(0);
        for shard in shards.iter_mut().flatten() {
            shard.resize(maximum, 0);
        }
        if self.codec.reconstruct_data(&mut shards).is_ok() {
            for (missing, shard) in missing.into_iter().zip(shards) {
                if missing && let Some(data) = shard.as_deref().and_then(data_payload) {
                    input(data);
                }
            }
        }
    }

    /// 封装一个 KCP 数据报，每发送十个数据报补充三个校验分片。
    pub(super) fn encode(&mut self, payload: &[u8], mut output: impl FnMut(&[u8])) -> Result<()> {
        let index = self.send_sequence as usize % SHARDS;
        let shard = &mut self.send_shards[index];
        shard.clear();
        shard.extend_from_slice(&u16::try_from(payload.len() + SHARD_LENGTH_BYTES)?.to_le_bytes());
        shard.extend_from_slice(payload);
        let mut datagram = [0; DATAGRAM_BYTES];
        output(seal(&mut datagram, self.send_sequence, DATA_FLAG, shard));
        self.send_sequence += 1;
        if index + 1 == DATA_SHARDS {
            let maximum = self.send_shards[..DATA_SHARDS]
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(0);
            for shard in &mut self.send_shards {
                shard.resize(maximum, 0);
            }
            self.codec.encode(&mut self.send_shards)?;
            for shard in &self.send_shards[DATA_SHARDS..] {
                output(seal(&mut datagram, self.send_sequence, PARITY_FLAG, shard));
                self.send_sequence = (self.send_sequence + 1) % SEQUENCE_LIMIT;
            }
        }
        Ok(())
    }
}

/// 写入分片序号、类型与净负载，返回待发送的数据报。
fn seal<'a>(output: &'a mut [u8], sequence: u32, flag: u16, shard: &[u8]) -> &'a [u8] {
    output[..4].copy_from_slice(&sequence.to_le_bytes());
    output[4..6].copy_from_slice(&flag.to_le_bytes());
    let end = FEC_HEADER_BYTES + shard.len();
    output[FEC_HEADER_BYTES..end].copy_from_slice(shard);
    &output[..end]
}
