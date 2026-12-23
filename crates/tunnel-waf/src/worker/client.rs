//! WAF worker 本地管道客户端。

use super::{PROTOCOL_VERSION, WorkerCommand, WorkerDecision, WorkerReply, WorkerRequest};
use crate::{Limits, WafMode, WafPolicy};
#[cfg(any(unix, windows))]
use anyhow::Context;
use anyhow::{Result, bail, ensure};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, RwLock, Semaphore};
#[cfg(any(unix, windows))]
use tokio::time::timeout;

const MAX_IN_FLIGHT: usize = 128;

#[derive(Clone)]
#[cfg_attr(not(unix), allow(dead_code))]
pub struct WorkerClient {
    path: PathBuf,
    timeout: Duration,
    max_frame: usize,
    fail_open: bool,
    in_flight: Arc<Semaphore>,
    policy_stale: Arc<AtomicBool>,
    expected_digest: Arc<RwLock<Option<String>>>,
    desired_policy: Arc<RwLock<Option<WafPolicy>>>,
    policy_lock: Arc<Mutex<()>>,
}

impl WorkerClient {
    pub fn new(
        path: PathBuf,
        timeout: Duration,
        max_frame: usize,
        fail_open: bool,
    ) -> Result<Self> {
        ensure!(
            !path.as_os_str().is_empty(),
            "WAF worker Socket 路径不能为空"
        );
        ensure!(
            (100..=120_000).contains(&timeout.as_millis()),
            "WAF worker 超时无效"
        );
        ensure!(
            (64 * 1024..=64 * 1024 * 1024).contains(&max_frame),
            "WAF worker 帧大小无效"
        );
        Ok(Self {
            path,
            timeout,
            max_frame,
            fail_open,
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            policy_stale: Arc::new(AtomicBool::new(false)),
            expected_digest: Arc::new(RwLock::new(None)),
            desired_policy: Arc::new(RwLock::new(None)),
            policy_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn fail_open(&self) -> bool {
        self.fail_open
    }

    /// 返回按 JSON Base64 帧预算折算的请求体上限。
    pub fn max_body_bytes(&self) -> usize {
        // Inspect 帧同时携带请求体和响应体，两段 Base64 数据共同占用帧预算。
        // 预留固定字段空间后按两段平均分配，避免响应阶段再次放大帧并发失败。
        (self.max_frame.saturating_sub(64 * 1024).saturating_mul(3) / 8).max(1)
    }

    /// 标记 worker 尚未确认当前进程内策略，后续请求必须走本地回退路径。
    pub fn mark_stale(&self) {
        self.policy_stale.store(true, Ordering::Release);
    }

    /// 保存服务端已接受的策略，供 worker 重启后自动重载。
    pub async fn set_desired_policy(&self, mode: WafMode, limits: Limits, seclang: String) {
        let _lock = self.policy_lock.lock().await;
        *self.desired_policy.write().await = Some(WafPolicy {
            mode,
            limits,
            seclang,
        });
        self.mark_stale();
    }

    pub async fn inspect(&self, request: WorkerRequest) -> Result<WorkerDecision> {
        self.ensure_policy().await?;
        let reply = self
            .exchange(WorkerCommand::Inspect {
                version: PROTOCOL_VERSION,
                request: Box::new(request),
            })
            .await;
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                self.mark_stale();
                return Err(error);
            }
        };
        self.decision(reply).await
    }

    pub async fn reload(&self, mode: WafMode, limits: Limits, seclang: String) -> Result<()> {
        let _lock = self.policy_lock.lock().await;
        let policy = WafPolicy {
            mode,
            limits,
            seclang,
        };
        self.policy_stale.store(true, Ordering::Release);
        let result = self.reload_unlocked(policy.clone()).await;
        if result.is_ok() {
            *self.desired_policy.write().await = Some(policy);
        }
        result
    }

    async fn reload_unlocked(&self, policy: WafPolicy) -> Result<()> {
        let reply = self
            .exchange(WorkerCommand::Reload {
                version: PROTOCOL_VERSION,
                mode: policy.mode,
                limits: policy.limits,
                seclang: policy.seclang,
            })
            .await;
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                self.mark_stale();
                return Err(error);
            }
        };
        match reply {
            WorkerReply::Reloaded {
                version,
                policy_digest,
            } if version == PROTOCOL_VERSION => {
                *self.expected_digest.write().await = Some(policy_digest);
                self.policy_stale.store(false, Ordering::Release);
                Ok(())
            }
            WorkerReply::Error { message, .. } => {
                self.mark_stale();
                bail!("WAF worker 重载失败：{message}")
            }
            _ => {
                self.mark_stale();
                bail!("WAF worker 返回了错误的重载响应")
            }
        }
    }

    pub async fn ping(&self) -> Result<()> {
        let reply = self
            .exchange(WorkerCommand::Ping {
                version: PROTOCOL_VERSION,
            })
            .await?;
        match reply {
            WorkerReply::Pong {
                version,
                policy_digest,
            } if version == PROTOCOL_VERSION => self.verify_digest(policy_digest).await,
            WorkerReply::Error { message, .. } => bail!("WAF worker ping 失败：{message}"),
            _ => bail!("WAF worker 返回了错误的 ping 响应"),
        }
    }

    async fn ensure_policy(&self) -> Result<()> {
        if !self.policy_stale.load(Ordering::Acquire) {
            return Ok(());
        }
        let _lock = self.policy_lock.lock().await;
        if !self.policy_stale.load(Ordering::Acquire) {
            return Ok(());
        }
        let policy = self
            .desired_policy
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("WAF worker 尚未确认当前策略"))?;
        self.reload_unlocked(policy).await
    }

    async fn decision(&self, reply: WorkerReply) -> Result<WorkerDecision> {
        match reply {
            WorkerReply::Decision {
                version,
                policy_digest,
                decision,
            } => {
                ensure!(version == PROTOCOL_VERSION, "WAF worker 协议版本不匹配");
                self.verify_digest(policy_digest).await?;
                Ok(decision)
            }
            WorkerReply::Error { message, .. } => bail!("WAF worker 拒绝请求：{message}"),
            _ => bail!("WAF worker 返回了错误的检查响应"),
        }
    }

    async fn verify_digest(&self, digest: String) -> Result<()> {
        ensure!(!digest.is_empty(), "WAF worker 未返回策略摘要");
        let mut expected = self.expected_digest.write().await;
        if let Some(value) = expected.as_ref()
            && value != &digest
        {
            self.mark_stale();
            bail!("WAF worker 策略摘要不匹配")
        }
        *expected = Some(digest);
        Ok(())
    }

    async fn exchange(&self, command: WorkerCommand) -> Result<WorkerReply> {
        let _permit = self
            .in_flight
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("WAF worker 并发队列已满"))?;
        #[cfg(unix)]
        {
            use super::{read_frame, write_frame};
            use tokio::net::UnixStream;
            timeout(self.timeout, async {
                let mut stream = UnixStream::connect(&self.path)
                    .await
                    .with_context(|| format!("连接 WAF worker {}", self.path.display()))?;
                write_frame(&mut stream, &command, self.max_frame).await?;
                let payload = read_frame(&mut stream, self.max_frame)
                    .await?
                    .context("WAF worker 未返回响应")?;
                serde_json::from_slice(&payload).context("解析 WAF worker 响应失败")
            })
            .await
            .map_err(|_| anyhow::anyhow!("WAF worker 请求超时"))?
        }
        #[cfg(windows)]
        {
            use super::{read_frame, write_frame};
            use tokio::net::windows::named_pipe::ClientOptions;
            timeout(self.timeout, async {
                let mut stream = ClientOptions::new().open(&self.path).with_context(|| {
                    format!("连接 WAF worker Named Pipe {}", self.path.display())
                })?;
                write_frame(&mut stream, &command, self.max_frame).await?;
                let payload = read_frame(&mut stream, self.max_frame)
                    .await?
                    .context("WAF worker 未返回响应")?;
                serde_json::from_slice(&payload).context("解析 WAF worker 响应失败")
            })
            .await
            .map_err(|_| anyhow::anyhow!("WAF worker 请求超时"))?
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = command;
            bail!("当前平台不支持 WAF worker 本地管道")
        }
    }
}
