//! 从客户端 key 签发本地证书，再原子保存证书、私钥及传输口令。

use super::{ActiveIdentity, ClientKeySource, Config, IdentityStore, StoredIdentity};
use anyhow::{Context, Result, bail, ensure};
use std::path::Path;
use tokio::io::AsyncReadExt;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::device_key::{CLIENT_KEY_LENGTH, Request, Response, valid_client_key};
use tunnel_transport as wire;

const MAX_DEVICE_KEY_BYTES: u64 = CLIENT_KEY_LENGTH as u64 + 2;

impl Config {
    /// 离线验证签发材料。首次启动前，本机可以暂无身份文件。
    pub async fn verify(&self) -> Result<Option<ActiveIdentity>> {
        let device_key = self.client_key.read().await?;
        match IdentityStore::current(&self.directory)? {
            Some(stored) => {
                verify_key(&stored, &pki::fingerprint(device_key.as_bytes()))?;
                self.activate(stored).map(Some)
            }
            None => {
                pki::client_tls(&self.root, None)?;
                Ok(None)
            }
        }
    }

    /// 恢复当前身份或使用新的本地私钥签发设备证书。
    pub async fn ensure_identity(&self) -> Result<ActiveIdentity> {
        let device_key = self.client_key.read().await?;
        let fingerprint = pki::fingerprint(device_key.as_bytes());
        let store = IdentityStore::lock(&self.directory)?;
        let current = IdentityStore::current(&self.directory)?;
        if let Some(stored) = current {
            verify_key(&stored, &fingerprint)?;
            return self.activate(stored);
        }
        // 候选私钥和 CSR 在拨号前落盘，重试时可获取同一次签发结果。
        let pending = store.pending(None, None, Some(&fingerprint))?;
        let request = Request {
            device_key,
            csr: pending.csr,
            refresh_only: false,
        };
        let response =
            wire::device_key::issue(&self.client_key_endpoint, &self.root, &self.dial, &request)
                .await?;
        let Response::Issued {
            chain,
            expires_at,
            transport_token,
        } = response
        else {
            bail!("服务器拒绝客户端 key 签发申请")
        };
        self.install(
            &store,
            StoredIdentity {
                identity: Identity {
                    chain,
                    key: pending.key,
                    expires_at,
                },
                device_key_fingerprint: fingerprint,
                transport_token,
            },
        )
    }

    /// 凭当前证书的本机私钥取回传输口令，保留证书代次及待确认的换证申请。
    pub async fn refresh_transport_token(
        &self,
        active: &ActiveIdentity,
    ) -> Result<Option<ActiveIdentity>> {
        let device_key = self.client_key.read().await?;
        let store = IdentityStore::lock(&self.directory)?;
        let mut stored = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        verify_key(&stored, &pki::fingerprint(device_key.as_bytes()))?;
        if stored.identity.chain != active.identity.chain {
            return self.activate(stored).map(Some);
        }
        let (_, csr) = pki::make_csr(Some(&stored.identity.key))?;
        let request = Request {
            device_key,
            csr,
            refresh_only: true,
        };
        let response =
            wire::device_key::issue(&self.client_key_endpoint, &self.root, &self.dial, &request)
                .await?;
        let Response::Issued {
            chain,
            expires_at,
            transport_token,
        } = response
        else {
            bail!("服务器拒绝更新设备传输口令")
        };
        ensure!(
            chain == stored.identity.chain && expires_at == stored.identity.expires_at,
            "传输口令响应与本机证书不匹配"
        );
        let token = wire::TransportToken::from_encoded(transport_token.as_bytes())?;
        let active_uses_token = active.tls.uses_transport_token(&token);
        if stored.transport_token != transport_token {
            stored.transport_token = transport_token;
            store.replace_current(&stored)?;
        }
        if active_uses_token {
            return Ok(None);
        }
        self.activate(stored).map(Some)
    }
}

impl ClientKeySource {
    async fn read(&self) -> Result<String> {
        match self {
            Self::Environment(value) => {
                check_client_key(value).context("TUNNEL_CLIENT_KEY 格式无效")?;
                Ok(value.clone())
            }
            Self::File(path) => read_device_key(path).await,
        }
    }
}

fn verify_key(stored: &StoredIdentity, fingerprint: &str) -> Result<()> {
    ensure!(
        stored.device_key_fingerprint == fingerprint,
        "客户端 key 与已保存身份不匹配，请为新的客户端 key 指定独立身份目录"
    );
    Ok(())
}

async fn read_device_key(path: &Path) -> Result<String> {
    ensure!(
        tokio::fs::metadata(path).await?.is_file(),
        "客户端 key 必须为普通文件"
    );
    let file = tokio::fs::File::open(path)
        .await
        .context("打开客户端 key 文件")?;
    ensure!(
        file.metadata().await?.is_file(),
        "客户端 key 必须为普通文件"
    );
    let mut bytes = Vec::with_capacity(MAX_DEVICE_KEY_BYTES as usize + 1);
    file.take(MAX_DEVICE_KEY_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    let raw = std::str::from_utf8(&bytes).context("客户端 key 文件须使用 UTF-8")?;
    let value = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    check_client_key(value)?;
    Ok(value.to_owned())
}

fn check_client_key(value: &str) -> Result<()> {
    ensure!(
        valid_client_key(value),
        "客户端密钥格式无效，新签发的密钥为 64 个小写十六进制字符"
    );
    Ok(())
}
