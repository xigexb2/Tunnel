//! 网关通信事件按种类独立计数和限流，控制台只显示固定说明与进程累计次数。
//! 创建于 2026-12-29T18:14:51+08:00，版本 0.0.9，用户 xigexb。

use std::{
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// 每类事件只有两个固定计数器。计数不参与业务同步，单调时钟决定输出时机。
macro_rules! event {
    ($name:ident, $level:ident, $seconds:literal, $message:literal) => {
        #[doc = $message]
        pub fn $name() {
            static TOTAL: AtomicU64 = AtomicU64::new(0);
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let count = TOTAL.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let now = START.elapsed().as_secs();
            let next = NEXT.load(Ordering::Relaxed);
            if now >= next && NEXT.compare_exchange(
                next, now.saturating_add($seconds), Ordering::Relaxed, Ordering::Relaxed
            ).is_ok() {
                tracing::$level!(target: "tunnel_console::gateway", runtime_event = "console.step",
                    code = stringify!($name), count, $message);
            }
        }
    };
}

event!(enrollment, info, 1, "收到设备证书申请");
event!(refresh, info, 2, "收到设备身份刷新请求");
event!(issued, info, 1, "已完成设备签发或身份刷新");
event!(retired, info, 1, "旧设备会话已清退");
event!(expired, warn, 2, "设备申请已失效，需要重新申请");
event!(unavailable, warn, 2, "设备签发暂不可用，请稍后重试");
event!(rejected, warn, 2, "设备签发或身份刷新被拒绝");
event!(rotation, info, 1, "设备证书轮换已签发");
event!(rotation_failed, warn, 2, "设备证书轮换失败");
event!(secure, debug, 5, "网关已完成传输握手");
event!(handshake_failed, warn, 5, "网关传输握手失败");
event!(auth_failed, warn, 2, "设备控制连接身份校验失败");
event!(oidc_failed, warn, 2, "设备身份提供方验证失败");
event!(admission_failed, warn, 2, "设备登录未通过准入策略");
event!(online, info, 1, "设备已认证，控制连接就绪");
event!(reconnected, info, 1, "设备控制连接已重建");
event!(heartbeat, debug, 30, "收到设备主动控制心跳");
event!(heartbeat_sent, debug, 30, "网关已发送控制心跳");
event!(timeout, warn, 2, "设备主动控制心跳超时");
event!(heartbeat_denied, warn, 2, "设备心跳未通过准入策略");
event!(revoked, info, 1, "身份已撤销，设备控制连接关闭");
event!(cert_expired, warn, 2, "证书已过期，设备控制连接关闭");
event!(disconnected, warn, 2, "设备控制连接异常中断");
event!(replaced, info, 1, "设备控制连接已被新会话替换");
event!(closed, info, 1, "设备控制连接关闭");
event!(applied, info, 2, "设备已确认应用运行配置");
event!(apply_failed, warn, 2, "设备反馈运行配置应用失败");
event!(resources, debug, 30, "网关收到设备资源采样");
// 连接活动审计已记录主体、位置和结果，这些计数器只保留调试级别。
event!(opening, debug, 10, "网关接收业务连接");
event!(established, debug, 10, "业务工作连接已建立");
event!(blocked, debug, 10, "安全组已拦截业务连接");
event!(finished, debug, 10, "业务连接已关闭");

/// 仅根据内部确定的断开原因选择固定事件，取消和异常终止都经过会话审计守卫。
pub(crate) fn disconnected_for(reason: &str) {
    match reason {
        "certificate_revoked" => revoked(),
        "certificate_expired" => cert_expired(),
        "heartbeat_timeout" => timeout(),
        "heartbeat_hook" => heartbeat_denied(),
        "connection_error" => disconnected(),
        "replaced" => replaced(),
        _ => closed(),
    }
}
