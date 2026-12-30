//! 并行保留尚未排除的协议，识别期间只借用入口已缓存的数据。
//!
//! 创建时间：2026-12-30T12:05:09+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod http;
mod links;
mod middleware;
mod mqtt;
mod remote;
mod requests;
mod services;
mod tls;
mod web;

use super::{Decision, shared};

/// TCP 入口允许暂存的最大首部或 CONNECT 报文长度，单位为字节。
pub(super) const MAX_PREFIX: usize = 64 * 1024;

/// 每位对应一个已选协议。分片抵达后不再重跑已明确拒绝的解析器。
pub(super) struct Candidates(u128);

const _: () = assert!(tunnel_storage::Mapping::TCP_BUSINESS_PROTOCOLS.len() <= 128);

impl Candidates {
    pub(super) fn new() -> Self {
        Self(u128::MAX)
    }

    /// 所有候选均使用同一份前缀，任一匹配即原样放行，全部排除立即关闭。
    pub(super) fn classify(
        &mut self,
        protocols: &[String],
        data: &[u8],
        previous: usize,
    ) -> Decision {
        let mut pending = 0;
        // 每次只遍历仍需后续数据的位，避免全选时重复遍历全部协议。
        while self.0 != 0 {
            let index = self.0.trailing_zeros() as usize;
            let Some(name) = protocols.get(index) else {
                break;
            };
            self.0 &= self.0 - 1;
            let decision = match name.as_str() {
                "http" | "http2" | "websocket" | "tls" | "https" | "mqtts" | "dot" => {
                    web::classify(name, data, previous)
                }
                "mqtt" => mqtt::classify(data),
                "webdav" | "ipp" | "http_connect" | "doh" | "grpc_web" | "soap" | "upnp"
                | "git" | "irc" | "rsync" | "ajp" | "fastcgi" => {
                    requests::classify(name, data, previous)
                }
                "clickhouse" | "oracle_tns" | "bolt" | "dubbo" | "thrift" | "hazelcast"
                | "pulsar" | "rocketmq" | "java_rmi" | "jdwp" | "drda" | "nsq" => {
                    middleware::classify(name, data, previous)
                }
                "bittorrent" | "bitcoin" | "monero" | "openvpn_tcp" | "pptp" | "iscsi" | "nfs"
                | "adb" | "ethernet_ip" | "fins_tcp" | "mc_protocol" | "smpp" => {
                    links::classify(name, data, previous)
                }
                "redis" | "postgresql" | "mongodb" | "mssql" | "amqp" | "kafka" | "memcached"
                | "zookeeper" | "cassandra" | "stomp" => services::classify(name, data, previous),
                "dns" | "sip" | "stun" | "turn" | "rtsp" | "syslog" | "xmpp" => {
                    shared::tcp(name, data, previous)
                }
                _ => remote::classify(name, data, previous),
            };
            match decision {
                Decision::Accept => return Decision::Accept,
                Decision::Reject => {}
                Decision::NeedMore => pending |= 1_u128 << index,
            }
        }
        self.0 = pending;
        if pending == 0 || data.len() >= MAX_PREFIX {
            Decision::Reject
        } else {
            Decision::NeedMore
        }
    }
}
