//! Route 53 的纯 Rust DNS-01 TXT 适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, Method, Request};
use sha2::{Digest, Sha256};
use tunnel_management::acme::Credentials;

#[path = "dns_route53_xml.rs"]
mod xml;
use xml::{matching_record_set, tag_values, unquote, xml_escape, xml_unescape};

type HmacSha256 = Hmac<Sha256>;

const SERVICE: &str = "route53";
const REGION: &str = "us-east-1";
const ENDPOINT: &str = "https://route53.amazonaws.com";
const AWS_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Route 53 的 HostedZone 和 TXT 记录操作客户端。
pub(crate) struct Route53Provider {
    client: Client,
    access_key_id: String,
    access_key_secret: String,
}

struct TxtSet {
    values: Vec<String>,
    ttl: u32,
}

impl Route53Provider {
    pub(crate) fn with_client(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            client,
            access_key_id: required(&credentials.access_key_id, "access_key_id")?,
            access_key_secret: required(&credentials.access_key_secret, "access_key_secret")?,
        })
    }

    async fn zone(&self, name: &str) -> Result<String> {
        let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
        ensure!(labels.len() >= 2, "Route 53 域名层级不足");
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = format!("{}.", labels[start..].join("."));
            let body = self
                .call(
                    Method::GET,
                    "/2013-04-01/hostedzonesbyname",
                    &[("DNSName", candidate.as_str()), ("MaxItems", "100")],
                    Vec::new(),
                )
                .await?;
            let names = tag_values(&body, "Name");
            let ids = tag_values(&body, "Id");
            for (zone_name, zone_id) in names.into_iter().zip(ids) {
                if zone_name.eq_ignore_ascii_case(&candidate) {
                    return Ok(zone_id.trim_start_matches("/hostedzone/").to_owned());
                }
            }
        }
        Err(anyhow!("Route 53 HostedZone 不存在"))
    }

    async fn txt_set(&self, zone_id: &str, name: &str) -> Result<Option<TxtSet>> {
        let record_name = format!("{}.", name.trim_end_matches('.'));
        let body = self
            .call(
                Method::GET,
                &format!("/2013-04-01/hostedzone/{zone_id}/rrset"),
                &[
                    ("name", record_name.as_str()),
                    ("type", "TXT"),
                    ("maxitems", "100"),
                ],
                Vec::new(),
            )
            .await?;
        let Some(record_set) = matching_record_set(&body, &record_name) else {
            return Ok(None);
        };
        let values = tag_values(record_set, "Value")
            .into_iter()
            .map(|value| unquote(&xml_unescape(&value)))
            .collect::<Vec<_>>();
        let ttl = tag_values(record_set, "TTL")
            .first()
            .and_then(|value| value.parse().ok())
            .unwrap_or(300);
        Ok(Some(TxtSet { values, ttl }))
    }

    async fn change_txt(
        &self,
        zone_id: &str,
        name: &str,
        values: &[String],
        ttl: u32,
        action: &str,
    ) -> Result<()> {
        let records = values
            .iter()
            .map(|value| {
                format!(
                    "<ResourceRecord><Value>&quot;{}&quot;</Value></ResourceRecord>",
                    xml_escape(value)
                )
            })
            .collect::<String>();
        let body = format!(
            "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name><Type>TXT</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            xml_escape(&format!("{}.", name.trim_end_matches('.')))
        );
        self.call(
            Method::POST,
            &format!("/2013-04-01/hostedzone/{zone_id}/rrset"),
            &[],
            body.into_bytes(),
        )
        .await
        .map(|_| ())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<String> {
        let mut url = url::Url::parse(&format!("{ENDPOINT}{path}"))?;
        for (key, value) in query {
            url.query_pairs_mut().append_pair(key, value);
        }
        let mut request = self
            .client
            .request(method, url)
            .header("content-type", "application/xml")
            .body(body.clone())
            .build()?;
        sign_request(
            &mut request,
            &self.access_key_id,
            &self.access_key_secret,
            &body,
        )?;
        let response = self.client.execute(request).await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "Route 53 API 请求失败");
        Ok(body)
    }
}

impl DnsProvider for Route53Provider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let zone_id = self.zone(name).await?;
            let existing = self.txt_set(&zone_id, name).await?;
            if existing
                .as_ref()
                .is_some_and(|set| set.values.iter().any(|item| item == value))
            {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: None,
                    owned: false,
                });
            }
            let mut values = existing.map(|set| set.values).unwrap_or_default();
            values.push(value.into());
            self.change_txt(&zone_id, name, &values, ttl, "UPSERT")
                .await?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: Some(zone_id),
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let zone_id = lease
                .record_id
                .as_deref()
                .map(str::to_owned)
                .unwrap_or(self.zone(&lease.name).await?);
            let Some(existing) = self.txt_set(&zone_id, &lease.name).await? else {
                return Ok(());
            };
            let all_values = existing.values;
            let values = all_values
                .iter()
                .filter(|item| *item != &lease.value)
                .cloned()
                .collect::<Vec<_>>();
            if values.is_empty() {
                self.change_txt(&zone_id, &lease.name, &all_values, existing.ttl, "DELETE")
                    .await
            } else {
                self.change_txt(&zone_id, &lease.name, &values, existing.ttl, "UPSERT")
                    .await
            }
        })
    }
}

fn sign_request(
    request: &mut Request,
    access_key_id: &str,
    access_key_secret: &str,
    body: &[u8],
) -> Result<()> {
    let now = Utc::now();
    let date = now.format("%Y%m%d").to_string();
    let timestamp = now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = hex_encode(&Sha256::digest(body));
    let host = request
        .url()
        .host_str()
        .ok_or_else(|| anyhow!("Route 53 请求缺少主机名"))?;
    let canonical_query = canonical_query(request.url());
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{timestamp}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        request.method(),
        request.url().path(),
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let scope = format!("{date}/{REGION}/{SERVICE}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        hex_encode(&Sha256::digest(canonical_request.as_bytes()))
    );
    let date_key = hmac_bytes(format!("AWS4{access_key_secret}").as_bytes(), &date)?;
    let region_key = hmac_bytes(&date_key, REGION)?;
    let service_key = hmac_bytes(&region_key, SERVICE)?;
    let signing_key = hmac_bytes(&service_key, "aws4_request")?;
    let signature = hex_encode(&hmac_bytes(&signing_key, &string_to_sign)?);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let headers = request.headers_mut();
    headers.insert("x-amz-date", timestamp.parse()?);
    headers.insert("x-amz-content-sha256", payload_hash.parse()?);
    headers.insert("authorization", authorization.parse()?);
    Ok(())
}

fn hmac_bytes(key: &[u8], value: &str) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).context("Route 53 签名密钥无效")?;
    mac.update(value.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hex_encode(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical_query(url: &url::Url) -> String {
    let mut pairs = url
        .query_pairs()
        .map(|(key, value)| {
            (
                utf8_percent_encode(&key, AWS_ENCODE).to_string(),
                utf8_percent_encode(&value, AWS_ENCODE).to_string(),
            )
        })
        .collect::<Vec<_>>();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn required(value: &Option<zeroize::Zeroizing<String>>, name: &str) -> Result<String> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| value.to_owned())
        .with_context(|| format!("Route 53 凭据缺少 {name}"))
}

#[cfg(test)]
mod tests {
    use super::{canonical_query, xml};

    #[test]
    fn parses_route53_xml_values() {
        let body = "<Name>example.com.</Name><Value>&quot;token&quot;</Value>";
        assert_eq!(xml::tag_values(body, "Name"), ["example.com."]);
        assert_eq!(
            xml::unquote(&xml::xml_unescape(&xml::tag_values(body, "Value")[0])),
            "token"
        );
    }

    #[test]
    fn sorts_aws_query_parameters() {
        let url =
            url::Url::parse("https://route53.amazonaws.com/x?MaxItems=100&DNSName=a.example.com.")
                .expect("URL 应有效");
        assert_eq!(canonical_query(&url), "DNSName=a.example.com.&MaxItems=100");
    }
}
