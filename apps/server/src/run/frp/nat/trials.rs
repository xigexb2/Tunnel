//! FRP v0.72.0 各探测模式的互补行为及尝试顺序

/// 探测的发送或接收端角色
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Role {
    Sender,
    Receiver,
}

impl Role {
    /// 返回 v0.72.0 线上角色名
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Sender => "sender",
            Self::Receiver => "receiver",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Behavior {
    pub(super) role: Role,
    pub(super) ttl: u8,
    pub(super) send_delay_ms: u32,
    pub(super) port_range: u16,
    pub(super) send_random: u16,
    pub(super) listen_random: u16,
}

#[derive(Clone, Copy)]
pub(super) struct Trial {
    pub(super) mode: u8,
    pub(super) behaviors: [Behavior; 2],
}

/// 构造发送端参数，延迟单位为毫秒
const fn sender(delay: u32, range: u16, random: u16) -> Behavior {
    Behavior {
        role: Role::Sender,
        ttl: 0,
        send_delay_ms: delay,
        port_range: range,
        send_random: random,
        listen_random: 0,
    }
}

/// 构造接收端参数，可带 TTL 和辅助端口选择
const fn receiver(ttl: u8, range: u16, random: u16) -> Behavior {
    Behavior {
        role: Role::Receiver,
        ttl,
        send_delay_ms: 0,
        port_range: range,
        send_random: 0,
        listen_random: random,
    }
}

/// 两端均为稳定映射时的上游尝试顺序
const MODE_0: [[Behavior; 2]; 10] = [
    [sender(0, 0, 0), receiver(7, 0, 0)],
    [receiver(7, 0, 0), sender(0, 0, 0)],
    [sender(0, 0, 0), receiver(4, 0, 0)],
    [receiver(4, 0, 0), sender(0, 0, 0)],
    [sender(0, 0, 0), receiver(0, 0, 0)],
    [receiver(0, 0, 0), sender(0, 0, 0)],
    [sender(5000, 0, 0), receiver(0, 0, 0)],
    [sender(10000, 0, 0), receiver(0, 0, 0)],
    [receiver(0, 0, 0), sender(5000, 0, 0)],
    [receiver(0, 0, 0), sender(10000, 0, 0)],
];

/// 稳定端尝试接收另一端可预测的映射端口
const MODE_1: [[Behavior; 2]; 6] = [
    [sender(0, 0, 0), receiver(7, 10, 0)],
    [sender(2000, 0, 0), receiver(7, 10, 0)],
    [sender(0, 0, 0), receiver(4, 10, 0)],
    [sender(2000, 0, 0), receiver(4, 10, 0)],
    [sender(0, 0, 0), receiver(0, 10, 0)],
    [sender(2000, 0, 0), receiver(0, 10, 0)],
];

/// 不稳定映射端从多端口尝试接收探测
const MODE_2: [[Behavior; 2]; 3] = [
    [sender(3000, 0, 1000), receiver(7, 0, 256)],
    [sender(3000, 0, 1000), receiver(4, 0, 256)],
    [sender(3000, 0, 1000), receiver(0, 0, 256)],
];

/// 两端的映射端口都可预测
const MODE_3: [[Behavior; 2]; 6] = [
    [sender(0, 10, 0), receiver(7, 10, 0)],
    [sender(0, 10, 0), receiver(4, 10, 0)],
    [sender(0, 10, 0), receiver(0, 10, 0)],
    [receiver(7, 10, 0), sender(0, 10, 0)],
    [receiver(4, 10, 0), sender(0, 10, 0)],
    [receiver(0, 10, 0), sender(0, 10, 0)],
];

/// 可预测映射端主动发送给另一端
const MODE_4: [[Behavior; 2]; 3] = [
    [sender(3000, 0, 1000), receiver(7, 2, 256)],
    [sender(3000, 0, 1000), receiver(4, 2, 256)],
    [sender(3000, 0, 1000), receiver(0, 2, 256)],
];

/// 按 v0.72.0 模式编号枚举探测行为
pub(super) fn for_mode(mode: u8) -> impl Iterator<Item = Trial> {
    let choices: &[[Behavior; 2]] = match mode {
        0 => &MODE_0,
        1 => &MODE_1,
        2 => &MODE_2,
        3 => &MODE_3,
        4 => &MODE_4,
        _ => &[],
    };
    choices
        .iter()
        .copied()
        .map(move |behaviors| Trial { mode, behaviors })
}
