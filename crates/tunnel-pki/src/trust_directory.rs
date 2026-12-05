//! PKI 轮换通过独立目录准备完整签发材料，服务端按指定目录启动

use super::{
    Issuer, certificates, fingerprint, now, parse_certificate, pqc, pqc_certificates,
    verify_server, write_new,
};
use anyhow::{Context, Result, ensure};
use rcgen::PublicKeyData;
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use std::{fs, path::Path};
use x509_parser::prelude::X509Certificate;
use zeroize::Zeroizing;

mod root_ca;
pub use root_ca::{
    IssuedIntermediate, RootCaFiles, generate_root, issue_intermediate, issue_successor,
};

/// 依次发布受信根、切换签发者和撤除旧信任的轮换阶段
#[derive(Clone, Copy)]
pub enum TrustStage {
    /// 将后继根加入信任包，继续使用当前 Tunnel CA
    Trust,
    /// 将签发者切换到已获得信任的后继 Tunnel CA
    Activate,
    /// 启用后继签发者后，从重叠信任包移除旧根
    Retire,
}

/// 已验证签发材料的公开指纹，根列表保持信任包中的顺序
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
    let root = root_ca::read_pem(&dir.join("root.pem"), 64 * 1024, "CERTIFICATE", 2)?;
    let issuer = root_ca::read_pem(&dir.join("issuer.pem"), 32 * 1024, "CERTIFICATE", 1)?;
    let issuer_key = root_ca::read_pem(&dir.join("issuer.key"), 8 * 1024, "PRIVATE KEY", 1)?;
    Material::from_pem(&root, issuer.to_string(), issuer_key)
}

impl Material {
    pub(super) fn from_pem(
        root: &str,
        issuer_cert: String,
        issuer_key: Zeroizing<String>,
    ) -> Result<Self> {
        let roots = pqc_certificates(root)?;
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
            pqc::verify_signed(&root, &root).context("根证书自签名无效")?;
            if signed_by_root(&cert, &root) {
                ensure!(signing.is_none(), "中间 CA 签发根无法唯一确定");
                signing = Some(root_der);
            }
        }
        signing.context("信任包没有有效的签发根证书")
    }

    pub(super) fn into_issuer(self) -> Result<Issuer> {
        let (issuer, _) = self.into_issuer_with_root()?;
        Ok(issuer)
    }

    fn into_issuer_with_root(self) -> Result<(Issuer, String)> {
        let root_der = self.signing_root()?;
        let signing_root = fingerprint(root_der.as_ref());
        let root = parse(root_der)?;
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
        let key = pqc::CertificateKey::new(Some(&self.issuer_key))?;
        ensure!(
            key.subject_public_key_info() == cert.public_key().raw,
            "中间 CA 私钥与证书不匹配"
        );
        let signing = rcgen::Issuer::from_ca_cert_der(&certs[0], key)?;
        let chain = pem_cert(&certs[0]);
        Ok((
            Issuer {
                signing,
                chain,
                certificate_der: certs[0].clone(),
                signing_root_has_name_constraints: root.name_constraints()?.is_some(),
                not_before,
                expires_at,
                fingerprint: fingerprint(certs[0].as_ref()),
            },
            signing_root,
        ))
    }
}

/// 返回通过签发链校验的公共代次信息，用于确认加载的 CA 与根信任
pub fn describe_trust(directory: &Path) -> Result<TrustStageResult> {
    let material = read(directory)?;
    let trusted_roots = material
        .roots
        .iter()
        .map(|root| fingerprint(root.as_ref()))
        .collect();
    let (issuer, signing_root) = material.into_issuer_with_root()?;
    Ok(TrustStageResult {
        issuer: issuer.fingerprint().to_owned(),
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
    let trusted_roots = material
        .roots
        .iter()
        .map(|root| fingerprint(root.as_ref()))
        .collect();
    let root_pem = material.roots.iter().map(pem_cert).collect::<String>();
    let issuer_cert = material.issuer_cert.clone();
    let issuer_key = material.issuer_key.clone();
    let (issuer, signing_root) = material.into_issuer_with_root()?;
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
    let certs = pqc_certificates(issuer_cert)?;
    ensure!(certs.len() == 1, "签发材料必须仅含一个中间 CA 证书");
    write_material(
        output,
        &[
            ("root.pem", roots.as_bytes()),
            ("issuer.pem", pem_cert(&certs[0]).as_bytes()),
            ("issuer.key", issuer_key.as_bytes()),
        ],
    )
}

fn write_material(output: &Path, materials: &[(&str, &[u8])]) -> Result<()> {
    ensure!(!output.exists(), "输出签发目录必须尚不存在");
    let output_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("输出目录名称无效")?;
    let staging = output.with_file_name(format!(".{output_name}.{}", super::random_secret()));
    fs::create_dir(&staging).context("创建暂存签发目录")?;
    // 先同步完整暂存目录再原子发布，减小运行时读取到半成品的窗口
    let result = (|| {
        for (name, contents) in materials {
            write_new(&staging.join(name), contents)?;
        }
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
        for (name, _) in materials {
            let _ = fs::remove_file(staging.join(name));
        }
        let _ = fs::remove_dir(&staging);
    }
    result
}

fn pem_cert(cert: &CertificateDer<'_>) -> String {
    pqc::pem_block("CERTIFICATE", cert.as_ref())
}

fn parse<'a>(cert: &'a CertificateDer<'_>) -> Result<X509Certificate<'a>> {
    parse_certificate(cert.as_ref()).context("CA 证书无效")
}

/// 从已认证的换证响应提取叶证书的 Tunnel CA，供本机验证证书与私钥。
pub fn renewal_signer(chain: &str) -> Result<String> {
    let chain = pqc_certificates(chain)?;
    let [_, signer] = chain.as_slice() else {
        anyhow::bail!("换证响应须包含设备证书和 Tunnel CA 证书");
    };
    let certificate = parse(signer)?;
    ca(&certificate, false)?;
    ensure!(
        certificate.validity().is_valid(),
        "Tunnel CA 未生效或已过期"
    );
    Ok(pem_cert(signer))
}

/// 校验 XTCP 签发证书与本地信任的 Tunnel CA 一致，或由已信任的部署根签署。
pub fn verify_p2p_anchor(root: &str, der: &[u8]) -> Result<()> {
    let anchor = parse_certificate(der).context("XTCP 签发证书无效")?;
    ca(&anchor, false)?;
    ensure!(anchor.validity().is_valid(), "XTCP 签发证书未生效或已过期");
    for root in pqc_certificates(root)? {
        if root.as_ref() == der {
            return Ok(());
        }
        let root = parse(&root)?;
        if ca(&root, true).is_ok()
            && pqc::verify_signed(&root, &root).is_ok()
            && signed_by_root(&anchor, &root)
        {
            // XTCP 将中间 CA 用作信任锚，只会验证该锚自带的名称约束。
            ensure!(
                root.name_constraints()?.is_none(),
                "XTCP 直连无法保留部署根的名称约束"
            );
            return Ok(());
        }
    }
    anyhow::bail!("本地证书配置不信任 XTCP 签发证书")
}

fn signed_by_root(cert: &X509Certificate<'_>, root: &X509Certificate<'_>) -> bool {
    root.validity().is_valid() && pqc::verify_signed(cert, root).is_ok()
}

fn ca(cert: &X509Certificate<'_>, root: bool) -> Result<()> {
    pqc::check_certificate(cert)?;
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
