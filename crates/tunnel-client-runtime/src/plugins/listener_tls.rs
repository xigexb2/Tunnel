//! 为本地插件验证并热更新 TLS 1.3 证书和私钥。

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use rustls::{ServerConfig, version::TLS13};
use rustls_pemfile::Item;
use sha2::{Digest, Sha256};
use std::{ffi::OsString, io::Read, path::Path, sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval_at},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

const MAX_CERT_BYTES: u64 = 256 * 1024;
const MAX_KEY_BYTES: u64 = 64 * 1024;
const MAX_CHAIN: usize = 8;
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
type Fingerprints = [[u8; 32]; 2];

pub(super) struct ListenerTls {
    source: Arc<Source>,
    fingerprints: Fingerprints,
    active: Identity,
}

pub(super) struct ActiveTls {
    current: watch::Receiver<Identity>,
    refresh: JoinHandle<()>,
}

impl ActiveTls {
    pub(super) fn acceptor(&self) -> Option<TlsAcceptor> {
        let identity = self.current.borrow();
        (identity.expires_at > tunnel_pki::now()).then(|| identity.acceptor.clone())
    }
}

impl Drop for ActiveTls {
    fn drop(&mut self) {
        self.refresh.abort();
    }
}

struct Source {
    certificate: PemFile,
    key: PemFile,
    alpn_protocols: &'static [&'static [u8]],
}

struct Identity {
    acceptor: TlsAcceptor,
    expires_at: i64,
}

impl ListenerTls {
    pub(super) fn start(self) -> ActiveTls {
        let (publish, current) = watch::channel(self.active);
        let refresh = tokio::spawn(refresh(self.source, self.fingerprints, publish));
        ActiveTls { current, refresh }
    }
}

pub(super) fn prepare(
    certificate_file: &Path,
    key_file: &Path,
    alpn_protocols: &'static [&'static [u8]],
) -> Result<ListenerTls> {
    let source = Arc::new(Source {
        certificate: PemFile::prepare(certificate_file).context("固定 TLS 插件证书目录")?,
        key: PemFile::prepare(key_file).context("固定 TLS 插件私钥目录")?,
        alpn_protocols,
    });
    let (fingerprints, active) = source.load(None)?.context("缺少 TLS 插件入口材料")?;
    Ok(ListenerTls {
        source,
        fingerprints,
        active,
    })
}

async fn refresh(source: Arc<Source>, mut active: Fingerprints, publish: watch::Sender<Identity>) {
    let mut tick = interval_at(Instant::now() + REFRESH_INTERVAL, REFRESH_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut failed = false;
    loop {
        tick.tick().await;
        let source = source.clone();
        let candidate = tokio::task::spawn_blocking(move || source.load(Some(active)))
            .await
            .context("TLS 插件证书检查任务结束")
            .and_then(|candidate| candidate);
        match candidate {
            Ok(Some((fingerprints, identity))) => {
                active = fingerprints;
                publish.send_replace(identity);
                failed = false;
                tracing::info!("TLS 插件已为新连接采用更新的证书");
            }
            Ok(None) => failed = false,
            Err(error) if !failed => {
                failed = true;
                tracing::warn!(%error, "TLS 插件证书更新失败，继续使用已加载的证书");
            }
            Err(_) => {}
        }
    }
}

impl Source {
    fn load(&self, active: Option<Fingerprints>) -> Result<Option<(Fingerprints, Identity)>> {
        let cert = self
            .certificate
            .read(MAX_CERT_BYTES)
            .context("读取 TLS 插件证书链")?;
        let key = self.key.read(MAX_KEY_BYTES).context("读取 TLS 插件私钥")?;
        let fingerprints = [Sha256::digest(&cert).into(), Sha256::digest(&key).into()];
        if active == Some(fingerprints) {
            return Ok(None);
        }
        let identity = parse(&cert, &key, self.alpn_protocols)?;
        Ok(Some((fingerprints, identity)))
    }
}

fn parse(mut cert: &[u8], mut key: &[u8], alpn_protocols: &[&[u8]]) -> Result<Identity> {
    let mut chain = Vec::new();
    for item in rustls_pemfile::read_all(&mut cert) {
        let Item::X509Certificate(certificate) = item.context("解析 TLS 插件证书链")? else {
            anyhow::bail!("TLS 插件证书文件仅允许包含证书");
        };
        ensure!(
            chain.len() < MAX_CHAIN,
            "TLS 插件证书链最多包含 {MAX_CHAIN} 张证书"
        );
        chain.push(certificate);
    }
    tunnel_pki::validate_pqc_chain(&chain).context("TLS 插件需要 ML-DSA-65 证书链")?;
    let leaf = chain.first().context("TLS 插件证书文件缺少证书")?;
    let expires_at = tunnel_pki::validate_server_leaf(leaf)?;
    let private_key = match rustls_pemfile::read_one(&mut key).context("解析 TLS 插件私钥")? {
        Some(Item::Pkcs8Key(key)) => key.into(),
        _ => anyhow::bail!("TLS 插件私钥须为 ML-DSA-65 PKCS#8 PEM"),
    };
    ensure!(
        rustls_pemfile::read_one(&mut key)
            .context("解析 TLS 插件私钥")?
            .is_none(),
        "TLS 插件私钥文件只能包含一个私钥"
    );
    let mut tls = ServerConfig::builder_with_provider(tunnel_pki::pqc_provider())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, private_key)
        .context("TLS 插件证书和私钥不匹配或无效")?;
    tls.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    tls.send_tls13_tickets = 0;
    Ok(Identity {
        acceptor: TlsAcceptor::from(Arc::new(tls)),
        expires_at,
    })
}

struct PemFile {
    directory: Dir,
    name: OsString,
}

impl PemFile {
    fn prepare(path: &Path) -> Result<Self> {
        // 锁定启动时解析的目录及文件名，允许同名文件原子替换。
        let path = path.canonicalize()?;
        let parent = path.parent().context("TLS 插件 PEM 路径缺少目录")?;
        let name = path.file_name().context("TLS 插件 PEM 路径缺少文件名")?;
        Ok(Self {
            directory: Dir::open_ambient_dir(parent, ambient_authority())?,
            name: name.to_owned(),
        })
    }

    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            // 先以非阻塞方式打开，再验证打开对象的类型，避免 FIFO 阻塞工作线程。
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = self.directory.open_with(&self.name, &options)?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "TLS 插件 PEM 路径必须是普通文件");
        ensure!(metadata.len() <= limit, "TLS 插件 PEM 文件过大");
        let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize + 1));
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= limit, "TLS 插件 PEM 文件过大");
        Ok(bytes)
    }
}
