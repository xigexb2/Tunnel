//! 报名根只签发短期客户端身份，私钥在离线环境保管和使用

use super::{Issuer, certificates, fingerprint, named_ca, write_new};
use anyhow::{Context, Result, ensure};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};
use x509_parser::prelude::parse_x509_certificate;

/// 将报名公钥证书提供给在线入口，私钥只写入独立离线文件
pub fn initialize_enrollment_ca(online_root: &Path, offline: &Path) -> Result<()> {
    let key = KeyPair::generate()?;
    let mut params = named_ca("xigexb Enrollment Root", 3650, &key);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = params.self_signed(&key)?.pem();
    write_new(&offline.join("root.key"), key.serialize_pem().as_bytes())?;
    write_new(&offline.join("root.pem"), root.as_bytes())?;
    write_new(online_root, root.as_bytes())
}

/// 使用离线根签署设备提交的 CSR，输出仅含 clientAuth 用途的短期叶证书
pub fn issue_enrollment_certificate(offline: &Path, csr: &Path, output: &Path) -> Result<()> {
    let certs = certificates(&fs::read_to_string(offline.join("root.pem"))?)?;
    let [root_der] = &certs[..] else {
        anyhow::bail!("离线报名目录须包含一张根证书");
    };
    let (_, root) = parse_x509_certificate(root_der.as_ref()).context("报名根证书无效")?;
    ensure!(
        root.is_ca()
            && root
                .basic_constraints()?
                .is_some_and(|constraints| constraints.value.path_len_constraint == Some(0))
            && root.validity().is_valid()
            && root.subject() == root.issuer()
            && root.verify_signature(None).is_ok(),
        "报名根证书须为禁止下级 CA 的有效自签名证书"
    );
    let key = KeyPair::from_pem(&fs::read_to_string(offline.join("root.key"))?)?;
    ensure!(
        key.public_key_der() == root.public_key().raw,
        "报名根私钥与证书不匹配"
    );
    let certificate = CertificateParams::from_ca_cert_der(root_der)?.self_signed(&key)?;
    let issuer = Issuer {
        certificate,
        key,
        chain: String::new(),
        expires_at: root.validity().not_after.timestamp(),
        fingerprint: fingerprint(root_der.as_ref()),
    };
    let mut request = String::new();
    const MAX_CSR_BYTES: u64 = 16 * 1024;
    File::open(csr)?
        .take(MAX_CSR_BYTES + 1)
        .read_to_string(&mut request)?;
    ensure!(
        request.len() as u64 <= MAX_CSR_BYTES,
        "报名 CSR 超过大小上限"
    );
    let (certificate, _) = issuer.device("xigexb Enrollment Client", &request)?;
    write_new(output, certificate.as_bytes())
}
