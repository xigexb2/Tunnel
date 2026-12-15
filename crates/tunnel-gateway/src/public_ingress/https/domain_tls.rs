//! 按握手域名校验上传证书的归属、代次和有效期。

use super::identity::{Generation, uploaded};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};
use tokio::sync::Semaphore;
use tunnel_session::State;
use tunnel_storage::{PublicDomain, normalize_public_host};

const MAX_CACHED_CERTIFICATES: usize = 256;
static LOAD_SLOTS: Semaphore = Semaphore::const_new(8);

#[derive(Default)]
pub(in crate::public_ingress) struct DomainTls(Mutex<HashMap<String, (String, Generation)>>);

impl DomainTls {
    pub(super) async fn resolve(&self, state: &State, name: &str) -> Result<Option<Generation>> {
        let changes = state.domain_certificates_changed.subscribe();
        let generation = self.lookup(state, name).await?;
        // 解析期间若有发布，按最新元数据重查一次。持续变更时拒绝本次握手。
        if changes.has_changed()? {
            let revision = state.domain_certificates_changed.subscribe();
            let generation = self.lookup(state, name).await?;
            ensure!(!revision.has_changed()?, "域名证书持续变更");
            return Ok(generation);
        }
        Ok(generation)
    }

    async fn lookup(&self, state: &State, name: &str) -> Result<Option<Generation>> {
        let name = normalize_public_host(name)?;
        let names = certificate_candidates(&name);
        let matched = state.db.public_domain_candidates(&names).await?;
        let Some(domain) = select_domain(&names, &matched) else {
            return Ok(None);
        };
        let Some(certificate) = &domain.certificate else {
            return Ok(None);
        };
        let now = tunnel_pki::now();
        ensure!(certificate.expires_at > now, "公网业务证书已过期");
        let host = domain.host.clone();
        let owner = domain.owner.clone();
        let fingerprint = certificate.fingerprint.clone();
        let cache_key = format!("{owner}/{host}");
        if let Some((_, generation)) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cache_key)
            .filter(|(cached, generation)| {
                *cached == fingerprint && generation.expires_at == certificate.expires_at
            })
            .cloned()
        {
            return Ok(Some(generation));
        }
        let generation = load(state, domain).await?;
        let mut cache = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|_, (_, generation)| generation.expires_at > now);
        if cache.len() >= MAX_CACHED_CERTIFICATES
            && !cache.contains_key(&cache_key)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, generation))| generation.loaded_at)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            cache_key,
            (generation.fingerprint.clone(), generation.clone()),
        );
        Ok(Some(generation))
    }
}

/// 保存路由时按握手相同的标准校验当前证书与密钥，检查结果不包含私钥。
pub async fn validate_active_domain_certificate(
    state: &State,
    domain: &PublicDomain,
) -> Result<()> {
    load(state, domain).await?;
    Ok(())
}

pub(in crate::public_ingress) async fn load(
    state: &State,
    domain: &PublicDomain,
) -> Result<Generation> {
    let certificate = domain.certificate.as_ref().context("域名未配置公网证书")?;
    ensure!(
        certificate.expires_at > tunnel_pki::now(),
        "公网业务证书已过期"
    );
    let cipher = state
        .domain_key_cipher
        .as_ref()
        .context("未配置公网证书私钥解密密钥")?
        .clone();
    let slot = LOAD_SLOTS.try_acquire().context("公网证书加载繁忙")?;
    let host = domain.host.clone();
    let owner = domain.owner.clone();
    let fingerprint = certificate.fingerprint.clone();
    let expires_at = certificate.expires_at;
    let material = state
        .db
        .domain_certificate_material(&host, &owner, &fingerprint)
        .await?
        .context("公网证书代次已变化")?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let key = cipher.open_domain_key(&owner, &host, &fingerprint, &material.sealed_key)?;
        let generation = uploaded(&host, material.certificate_pem.as_bytes(), &key)?;
        ensure!(generation.fingerprint == fingerprint, "公网证书指纹不匹配");
        ensure!(
            generation.expires_at == expires_at && expires_at > tunnel_pki::now(),
            "公网证书有效期不匹配或已过期"
        );
        Ok(generation)
    })
    .await?
}

/// WSS 在升级前复查精确域名归属，证书选择与 TLS 握手一致。
pub(in crate::public_ingress) async fn active_for_owner(
    state: &State,
    name: &str,
    owner: &str,
) -> Result<bool> {
    let names = certificate_candidates(name);
    let matched = state.db.public_domain_candidates(&names).await?;
    if !matched
        .iter()
        .any(|domain| domain.host == name && domain.owner == owner)
    {
        return Ok(false);
    }
    Ok(select_domain(&names, &matched)
        .and_then(|domain| domain.certificate.as_ref())
        .is_some_and(|cert| cert.expires_at > tunnel_pki::now()))
}

/// 证书只允许一级通配匹配，且仅在精确域名未配置证书时回退。
fn certificate_candidates(name: &str) -> Vec<String> {
    let mut names = vec![name.to_owned()];
    if name.parse::<std::net::Ipv4Addr>().is_err()
        && let Some((_, suffix)) = name.split_once('.')
        && suffix.contains('.')
    {
        names.push(format!("*.{suffix}"));
    }
    names
}

fn select_domain<'a>(names: &[String], matched: &'a [PublicDomain]) -> Option<&'a PublicDomain> {
    let mut candidates = names
        .iter()
        .filter_map(|name| matched.iter().find(|domain| &domain.host == name));
    let first = candidates.next()?;
    if first.certificate.is_some() {
        return Some(first);
    }
    candidates.find(|domain| domain.owner == first.owner && domain.certificate.is_some())
}
