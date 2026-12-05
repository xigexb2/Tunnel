//! 本机运维通过设备身份目录内的锁和短期请求交换执行。

mod storage;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, TryLockError},
    io::ErrorKind,
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use storage::Directory;
use uuid::Uuid;

const RUN_LOCK: &str = "run.lock";
const REQUEST_LOCK: &str = "request.lock";
const INSTANCE: &str = "instance.json";
const REQUEST: &str = "request.json";
const RESPONSE: &str = "response.json";
const WAIT: Duration = Duration::from_secs(25);

/// 控制连接阶段由网关的就绪确认和连接退出结果更新。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionPhase {
    Connecting,
    Online,
    Reconnecting,
    RecoveringIdentity,
    IdentityExpired,
    Stopped,
}

/// 本机运行状态。离线时不返回上次进程或配置代次的缓存。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ClientStatus {
    pub phase: ConnectionPhase,
    pub process_id: Option<u32>,
    pub config_generation: Option<u64>,
    pub identity_expires_at: Option<i64>,
    pub relay_configured: Option<bool>,
}

impl ClientStatus {
    pub fn stopped() -> Self {
        Self {
            phase: ConnectionPhase::Stopped,
            process_id: None,
            config_generation: None,
            identity_expires_at: None,
            relay_configured: None,
        }
    }
}

/// 在持有设备身份目录访问权限的进程中调用的 Rust 运维接口。
///
/// 方法同步等待本地进程应答。异步应用可在阻塞任务中调用。
pub struct ClientOperations {
    identity: PathBuf,
}

impl ClientOperations {
    pub fn new(identity: impl Into<PathBuf>) -> Self {
        Self {
            identity: identity.into(),
        }
    }

    /// 返回当前进程和已确认的控制连接状态。
    pub fn status(&self) -> Result<ClientStatus> {
        self.execute(Operation::Status)
    }

    /// 重新读取运行实例原有连接配置，变更生效时重新建立控制连接。
    pub fn reload(&self) -> Result<ClientStatus> {
        self.execute(Operation::Reload)
    }

    /// 请求退出并等待当前运行代次释放。已经停止时直接返回。
    pub fn stop(&self) -> Result<ClientStatus> {
        self.execute(Operation::Stop)
    }

    fn execute(&self, operation: Operation) -> Result<ClientStatus> {
        let Some(dir) = Directory::open(&self.identity, false)? else {
            return not_running(operation);
        };
        let run_lock = match dir.lock_file(RUN_LOCK, false) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return not_running(operation),
            Err(error) => return Err(error).context("打开客户端运行锁"),
        };
        if !locked(&run_lock)? {
            return not_running(operation);
        }
        let request_lock = dir.lock_file(REQUEST_LOCK, true)?;
        request_lock
            .try_lock()
            .context("已有本机运维请求正在处理")?;
        let started = Instant::now();
        let instance = instance(&dir, &run_lock, started)?;
        let id = Uuid::new_v4();
        let request = Request {
            instance,
            id,
            operation,
            expires_at: now_millis().saturating_add(WAIT.as_millis() as u64),
        };
        dir.write(REQUEST, &request)?;
        loop {
            if let Some(reply) = dir.read::<Response>(RESPONSE)?
                && reply.instance == instance
                && reply.id == id
            {
                if operation == Operation::Stop && reply.outcome.is_ok() {
                    // 应答先于运行锁释放。新进程已接管时，仅确认请求针对的旧代次退出。
                    while locked(&run_lock)? && dir.read::<Uuid>(INSTANCE)? == Some(instance) {
                        wait(started)?;
                    }
                }
                return reply.outcome.map_err(Into::into);
            }
            if !locked(&run_lock)? {
                return not_running(operation);
            }
            ensure!(
                dir.read::<Uuid>(INSTANCE)? == Some(instance),
                "客户端运行实例已更换，请重新发起操作"
            );
            wait(started)?;
        }
    }
}

fn instance(dir: &Directory, lock: &File, started: Instant) -> Result<Uuid> {
    loop {
        if let Some(instance) = dir.read(INSTANCE)? {
            return Ok(instance);
        }
        ensure!(locked(lock)?, "客户端未在运行");
        wait(started)?;
    }
}

fn wait(started: Instant) -> Result<()> {
    ensure!(started.elapsed() < WAIT, "等待客户端运维应答超时");
    sleep(Duration::from_millis(80));
    Ok(())
}

fn locked(file: &File) -> Result<bool> {
    match file.try_lock() {
        Ok(()) => {
            file.unlock().context("释放客户端运行探测锁")?;
            Ok(false)
        }
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(error) => Err(error).context("检查客户端运行锁"),
    }
}

fn not_running(operation: Operation) -> Result<ClientStatus> {
    if operation == Operation::Reload {
        bail!("客户端未在运行");
    }
    Ok(ClientStatus::stopped())
}

fn now_millis() -> u64 {
    let value = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// 设备进程支持的本机操作。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Status,
    Reload,
    Stop,
}

/// 可与重载应答一起写出的脱敏错误。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationError {
    ConfigurationRejected,
    GatewayUnavailable,
    IdentityChanged,
    ReplacementIdentityRequired,
    LoggingRestartRequired,
}

impl std::fmt::Display for OperationError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::ConfigurationRejected => "启动配置校验失败，未切换配置",
            Self::GatewayUnavailable => "新配置的网关预检失败，未切换配置",
            Self::IdentityChanged => "设备身份在重载时发生变化，未切换配置",
            Self::ReplacementIdentityRequired => {
                "设备证书已过期，请配置管理员授权的同一设备的新证书、私钥和 Tunnel CA 后重载"
            }
            Self::LoggingRestartRequired => "日志级别或日志目录已变更，请重启客户端生效",
        })
    }
}

impl std::error::Error for OperationError {}

#[derive(Deserialize, Serialize)]
pub struct Request {
    instance: Uuid,
    id: Uuid,
    operation: Operation,
    expires_at: u64,
}

impl Request {
    pub fn operation(&self) -> Operation {
        self.operation
    }
}

#[derive(Deserialize, Serialize)]
struct Response {
    instance: Uuid,
    id: Uuid,
    outcome: std::result::Result<ClientStatus, OperationError>,
}

/// 设备进程持有的单实例运维入口。
pub struct OperationsHost {
    dir: Directory,
    _lock: File,
    instance: Uuid,
}

impl OperationsHost {
    pub fn acquire(identity: &Path) -> Result<Self> {
        let dir = Directory::open(identity, true)?.context("设备运维目录未创建")?;
        let lock = dir.lock_file(RUN_LOCK, true)?;
        lock.try_lock().context("同一设备身份已有客户端运行")?;
        let instance = Uuid::new_v4();
        dir.write(INSTANCE, &instance)?;
        Ok(Self {
            dir,
            _lock: lock,
            instance,
        })
    }

    /// 读取当前代次尚未处理的有效请求。
    pub fn pending(&self) -> Result<Option<Request>> {
        let request_lock = self.dir.lock_file(REQUEST_LOCK, true)?;
        if !locked(&request_lock)? {
            return Ok(None);
        }
        let Some(request) = self.dir.read::<Request>(REQUEST)? else {
            return Ok(None);
        };
        if request.instance != self.instance || request.expires_at < now_millis() {
            return Ok(None);
        }
        if self
            .dir
            .read::<Response>(RESPONSE)?
            .is_some_and(|reply| reply.instance == self.instance && reply.id == request.id)
        {
            return Ok(None);
        }
        Ok(Some(request))
    }

    pub fn respond(
        &self,
        request: Request,
        outcome: std::result::Result<ClientStatus, OperationError>,
    ) -> Result<()> {
        self.dir.write(
            RESPONSE,
            &Response {
                instance: self.instance,
                id: request.id,
                outcome,
            },
        )
    }
}

impl Drop for OperationsHost {
    fn drop(&mut self) {
        // 先撤下实例标识，再释放运行锁，避免下一个客户端收到旧实例标识。
        let _ = self.dir.remove(INSTANCE);
    }
}
