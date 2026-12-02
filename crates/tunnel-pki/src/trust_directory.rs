//! PKI 轮换通过独立目录准备完整签发材料，服务端按指定目录启动

use super::{
    Issuer, certificates, fingerprint, issuer_params, now, parse_certificate, verify_server,
    write_new,
};
use anyhow::{Context, Result, ensure};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use std::{fs, path::Path};
use x509_parser::prelude::X509Certificate;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub enum TrustStage {
    Trust,
    Activate,
    Retire,
}

#[derive(Serialize)]
pub struct TrustStageResult {
    pub issuer: String,
    pub signing_root: String,
    pub trusted_roots: Vec<String>,
}

pub(super) struct Material {
    issuer_cert: String,
    issuer_key: Zeroizing<String>,
    roots: Vec<CertificateDer<'static>>,
}

pub(super) fn read(dir: &Path) -> Result<Material> {
    Material::from_pem(
        &fs::read_to_string(dir.join("root.pem"))?,
        fs::read_to_string(dir.join("issuer.pem"))?,
        fs::read_to_string(dir.join("issuer.key"))?,
    )
}

/// 使用离线根生成独立后继中间 CA，输出目录只保存在线签发材料
pub fn issue_successor(offline: &Path, output: &Path) -> Result<TrustStageResult> {
    let root = fs::read_to_string(offline.join("root.pem"))?;
    let key = Zeroizing::new(fs::read_to_string(offline.join("root.key"))?);
    let issued = issue_intermediate(&root, &key)?;
    write_stage(output, &issued.root, &issued.certificate, &issued.key)?;
    Ok(issued.trust)
}

/// 首次启动所需的在线签发材料。输出中只保留公开的根证书。
pub struct IssuedIntermediate {
    pub root: String,
    pub certificate: String,
    pub key: Zeroizing<String>,
    trust: TrustStageResult,
}

/// 用部署方的根 CA 和相符的私钥签发中间 CA，签发有效期不超过根证书。
pub fn issue_intermediate(root_pem: &str, root_key_pem: &str) -> Result<IssuedIntermediate> {
    let roots = certificates(root_pem)?;
    let [root_der] = &roots[..] else {
        anyhow::bail!("离线根目录必须只包含一个根证书");
    };
    let root = parse(root_der)?;
    ca(&root, true)?;
    ensure!(
        root.validity().is_valid()
            && root.issuer() == root.subject()
            && root.verify_signature(None).is_ok(),
        "离线根证书签名或有效期无效"
    );
    let root_key = KeyPair::from_pem(root_key_pem)?;
    ensure!(
        root_key.public_key_der() == root.public_key().raw,
        "离线根私钥与证书不匹配"
    );
    // rcgen 0.13 需要证书对象作为签名上下文，信任包始终使用原始根证书。
    let root_issuer = CertificateParams::from_ca_cert_der(root_der)?.self_signed(&root_key)?;
    let issuer_key = KeyPair::generate()?;
    let mut params = issuer_params(&issuer_key);
    params.not_before = params
        .not_before
        .max(root.validity().not_before.to_datetime());
    params.not_after = params
        .not_after
        .min(root.validity().not_after.to_datetime());
    ensure!(
        params.not_after.unix_timestamp() >= now() + 3600,
        "离线根剩余有效期不足一小时"
    );
    let issuer = params.signed_by(&issuer_key, &root_issuer, &root_key)?;
    let issued = parse(issuer.der())?;
    ensure!(
        issued.issuer().as_raw() == root.subject().as_raw()
            && issued.verify_signature(Some(root.public_key())).is_ok(),
        "部署根的主题名称或公钥无法用于签发，请检查 CA 证书格式"
    );
    let signing_root = fingerprint(root_der.as_ref());
    Ok(IssuedIntermediate {
        root: pem_cert(root_der),
        certificate: issuer.pem(),
        key: Zeroizing::new(issuer_key.serialize_pem()),
        trust: TrustStageResult {
            issuer: fingerprint(issuer.der().as_ref()),
            trusted_roots: vec![signing_root.clone()],
            signing_root,
        },
    })
}

impl Material {
    pub(super) fn from_pem(root: &str, issuer_cert: String, issuer_key: String) -> Result<Self> {
        let issuer_key = Zeroizing::new(issuer_key);
        let roots = certificates(root)?;
        ensure!(
            (1..=2).contains(&roots.len()),
            "信任包必须有一个或两个根证书"
        );
        Ok(Self {
            issuer_cert,
            issuer_key,
            roots,
        })
    }

    fn signing_root(&self) -> Result<&CertificateDer<'static>> {
        if let [first, second] = &self.roots[..] {
            ensure!(
                parse(first)?.subject() != parse(second)?.subject(),
                "重叠信任包中的两个根证书主题名称相同，请使用当前版本重新生成后继签发材料"
            );
        }
        let certs = certificates(&self.issuer_cert)?;
        ensure!(certs.len() == 1, "签发材料必须仅含一个中间 CA 证书");
        let cert = parse(&certs[0])?;
        ensure!(cert.validity().is_valid(), "中间 CA 未生效或已到期");
        ca(&cert, false)?;
        let mut signing = None;
        for root_der in &self.roots {
            let root = parse(root_der)?;
            ca(&root, true)?;
            ensure!(
                root.issuer() == root.subject() && root.verify_signature(None).is_ok(),
                "根证书自签名无效"
            );
            if signed_by_root(&cert, &root) {
                ensure!(signing.is_none(), "中间 CA 签发根无法唯一确定");
                signing = Some(root_der);
            }
        }
        signing.context("信任包没有有效的签发根证书")
    }

    pub(super) fn into_issuer(self) -> Result<Issuer> {
        let root = parse(self.signing_root()?)?;
        let certs = certificates(&self.issuer_cert)?;
        let cert = parse(&certs[0])?;
        let not_before = cert
            .validity()
            .not_before
            .to_datetime()
            .max(root.validity().not_before.to_datetime());
        let expires_at = cert
            .validity()
            .not_after
            .timestamp()
            .min(root.validity().not_after.timestamp());
        let key = KeyPair::from_pem(&self.issuer_key)?;
        ensure!(
            key.public_key_der() == cert.public_key().raw,
            "中间 CA 私钥与证书不匹配"
        );
        let certificate =
            CertificateParams::from_ca_cert_pem(&self.issuer_cert)?.self_signed(&key)?;
        let chain = pem_cert(&certs[0]);
        Ok(Issuer {
            certificate,
            key,
            chain,
            certificate_der: certs[0].clone(),
            not_before,
            expires_at,
            fingerprint: fingerprint(certs[0].as_ref()),
        })
    }
}

/// 返回通过签发链校验的公共代次信息，用于确认加载的 CA 与根信任
pub fn describe_trust(directory: &Path) -> Result<TrustStageResult> {
    let material = read(directory)?;
    let signing_root = fingerprint(material.signing_root()?.as_ref());
    let trusted_roots = material
        .roots
        .iter()
        .map(|root| fingerprint(root.as_ref()))
        .collect();
    Ok(TrustStageResult {
        issuer: material.into_issuer()?.fingerprint().to_owned(),
        signing_root,
        trusted_roots,
    })
}

impl TrustStageResult {
    /// 同时绑定当前签发者、签发根和完整信任包
    pub fn generation(&self) -> String {
        fingerprint(
            format!(
                "{}:{}:{}",
                self.issuer,
                self.signing_root,
                self.trusted_roots.join(",")
            )
            .as_bytes(),
        )
    }
}

/// 生成尚不存在的新目录并验证本机服务端可用的叶证书
pub fn prepare_trust_stage(
    current: &Path,
    successor: Option<&Path>,
    output: &Path,
    host: &str,
    phase: TrustStage,
) -> Result<TrustStageResult> {
    let mut material = read(current)?;
    let current_root = material.signing_root()?.clone();
    let current_issuer = material.issuer_cert.clone();
    match phase {
        TrustStage::Trust | TrustStage::Activate => {
            let successor = read(successor.context("本阶段必须提供后继签发目录")?)?;
            ensure!(successor.roots.len() == 1, "后继签发目录必须只包含其签发根");
            let new_root = successor.signing_root()?.clone();
            if matches!(phase, TrustStage::Trust) {
                ensure!(
                    material.roots.len() == 1,
                    "当前已有重叠信任包，请先完成现有轮换"
                );
                if new_root != current_root {
                    material.roots.push(new_root);
                }
                successor.into_issuer()?.server(host)?;
            } else {
                ensure!(
                    material.roots.contains(&new_root),
                    "部署包含后继根的重叠信任包后才能启用签发"
                );
                ensure!(
                    certificates(&current_issuer)? != certificates(&successor.issuer_cert)?,
                    "后继中间 CA 必须使用新证书"
                );
                material.issuer_cert = successor.issuer_cert;
                material.issuer_key = successor.issuer_key;
            }
        }
        TrustStage::Retire => {
            ensure!(successor.is_none(), "撤旧阶段只接受当前签发目录");
            ensure!(
                material.roots.len() == 2 && material.roots.last() == Some(&current_root),
                "只能从已启用后继签发的重叠信任包撤旧"
            );
            material.roots = vec![current_root];
        }
    }
    let signing_root = fingerprint(material.signing_root()?.as_ref());
    let trusted_roots = material
        .roots
        .iter()
        .map(|root| fingerprint(root.as_ref()))
        .collect();
    let root_pem = material.roots.iter().map(pem_cert).collect::<String>();
    let issuer_cert = material.issuer_cert.clone();
    let issuer_key = material.issuer_key.clone();
    let issuer = material.into_issuer()?;
    ensure!(
        issuer.expires_at >= now() + 3600,
        "签发材料剩余有效期不足一小时"
    );
    verify_server(&root_pem, host, &issuer.server(host)?)?;
    write_stage(output, &root_pem, &issuer_cert, &issuer_key)?;
    Ok(TrustStageResult {
        issuer: issuer.fingerprint().to_owned(),
        signing_root,
        trusted_roots,
    })
}

fn write_stage(output: &Path, roots: &str, issuer_cert: &str, issuer_key: &str) -> Result<()> {
    ensure!(!output.exists(), "输出签发目录必须尚不存在");
    let output_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("输出目录名称无效")?;
    let staging = output.with_file_name(format!(".{output_name}.{}", super::random_secret()));
    fs::create_dir(&staging).context("创建暂存签发目录")?;
    let result = (|| {
        write_new(&staging.join("root.pem"), roots.as_bytes())?;
        let certs = certificates(issuer_cert)?;
        write_new(&staging.join("issuer.pem"), pem_cert(&certs[0]).as_bytes())?;
        write_new(&staging.join("issuer.key"), issuer_key.as_bytes())?;
        #[cfg(unix)]
        fs::File::open(&staging)?
            .sync_all()
            .context("同步暂存签发目录")?;
        fs::rename(&staging, output).context("发布签发目录")?;
        #[cfg(unix)]
        {
            let parent = output.parent().filter(|path| !path.as_os_str().is_empty());
            fs::File::open(parent.unwrap_or(Path::new(".")))?
                .sync_all()
                .context("同步已发布签发目录的父目录")?;
        }
        Ok(())
    })();
    if result.is_err() {
        for name in ["root.pem", "issuer.pem", "issuer.key"] {
            let _ = fs::remove_file(staging.join(name));
        }
        let _ = fs::remove_dir(&staging);
    }
    result
}

fn pem_cert(cert: &CertificateDer<'_>) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    let encoded = STANDARD.encode(cert.as_ref());
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("Base64 文本始终为 ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn parse<'a>(cert: &'a CertificateDer<'_>) -> Result<X509Certificate<'a>> {
    parse_certificate(cert.as_ref()).context("CA 证书无效")
}

/// 校验认证信令上的 XTCP 中间签发证书由本地信任包中的有效部署根签署。
pub fn verify_p2p_anchor(root: &str, der: &[u8]) -> Result<()> {
    let anchor = parse_certificate(der).context("XTCP 签发证书无效")?;
    ca(&anchor, false)?;
    ensure!(anchor.validity().is_valid(), "XTCP 签发证书未生效或已过期");
    for root in certificates(root)? {
        let root = parse(&root)?;
        if ca(&root, true).is_ok()
            && root.subject() == root.issuer()
            && root.verify_signature(None).is_ok()
            && signed_by_root(&anchor, &root)
        {
            return Ok(());
        }
    }
    anyhow::bail!("XTCP 签发证书未由本地部署根签署")
}

fn signed_by_root(cert: &X509Certificate<'_>, root: &X509Certificate<'_>) -> bool {
    root.validity().is_valid()
        && cert.issuer() == root.subject()
        && cert.verify_signature(Some(root.public_key())).is_ok()
}

fn ca(cert: &X509Certificate<'_>, root: bool) -> Result<()> {
    let constraints = cert.basic_constraints()?.context("签发证书缺少基本约束")?;
    let usage = cert.key_usage()?.context("签发证书缺少密钥用途")?;
    let valid_depth = if root {
        constraints.value.path_len_constraint != Some(0)
    } else {
        constraints.value.path_len_constraint == Some(0)
    };
    ensure!(
        constraints.value.ca && valid_depth && usage.value.key_cert_sign(),
        "CA 签发用途或目录层级无效"
    );
    Ok(())
}
