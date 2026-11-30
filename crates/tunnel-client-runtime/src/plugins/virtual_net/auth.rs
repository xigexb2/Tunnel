//! 使用两个随机质询校验对端持有独立的虚拟网络密钥

use super::Addresses;
use anyhow::{Result, anyhow, ensure};
use ring::{hmac, rand::SecureRandom};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAGIC: [u8; 4] = *b"XVN1";
const NONCE: usize = 32;
const TAG: usize = 32;

pub(super) async fn provider(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    secret: &[u8; 32],
    addresses: Addresses,
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let nonce = nonce()?;
    let mut greeting = [0; MAGIC.len() + NONCE];
    greeting[..MAGIC.len()].copy_from_slice(&MAGIC);
    greeting[MAGIC.len()..].copy_from_slice(&nonce);
    stream.write_all(&greeting).await?;
    let mut response = [0; NONCE + TAG];
    stream.read_exact(&mut response).await?;
    let endpoints = addresses.endpoints();
    let mut payload = transcript(endpoints, &nonce, &response[..NONCE], b'V');
    verify(&key, &payload, &response[NONCE..])?;
    payload[0] = b'P';
    stream
        .write_all(hmac::sign(&key, &payload).as_ref())
        .await?;
    Ok(())
}

pub(super) async fn visitor(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    secret: &[u8; 32],
    addresses: Addresses,
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut greeting = [0; MAGIC.len() + NONCE];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting.starts_with(&MAGIC), "虚拟网络协议版本不匹配");
    let nonce = nonce()?;
    let [local, peer] = addresses.endpoints();
    let mut payload = transcript([peer, local], &greeting[MAGIC.len()..], &nonce, b'V');
    let mut response = [0; NONCE + TAG];
    response[..NONCE].copy_from_slice(&nonce);
    response[NONCE..].copy_from_slice(hmac::sign(&key, &payload).as_ref());
    stream.write_all(&response).await?;
    let mut tag = [0; TAG];
    stream.read_exact(&mut tag).await?;
    payload[0] = b'P';
    verify(&key, &payload, &tag)
}

fn verify(key: &hmac::Key, payload: &[u8], tag: &[u8]) -> Result<()> {
    hmac::verify(key, payload, tag).map_err(|_| anyhow!("虚拟网络对端认证不匹配"))
}

fn nonce() -> Result<[u8; NONCE]> {
    let mut nonce = [0; NONCE];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("生成虚拟网络质询失败"))?;
    Ok(nonce)
}

fn transcript(
    [provider, visitor]: [IpAddr; 2],
    challenge: &[u8],
    nonce: &[u8],
    role: u8,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + MAGIC.len() + NONCE * 2 + 32);
    payload.push(role);
    payload.extend(MAGIC);
    payload.push(if provider.is_ipv4() { 4 } else { 6 });
    for address in [provider, visitor] {
        match address {
            IpAddr::V4(ip) => payload.extend(ip.octets()),
            IpAddr::V6(ip) => payload.extend(ip.octets()),
        }
    }
    payload.extend(challenge);
    payload.extend(nonce);
    payload
}
