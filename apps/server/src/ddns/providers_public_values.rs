//! 公共服务商的 TXT、CNAME 和其他文本记录读写。

use super::{PublicProvider, Zone};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tunnel_ddns::{
    DdnsRecord, DdnsRecordType, DdnsRecordUpdateRequest, DdnsRecordUpdateResult, DdnsRecordValue,
    ProviderUpdateRequest,
};

impl PublicProvider {
    pub(super) async fn record_value(
        &self,
        zone: &Zone,
        name: &str,
        record_type: DdnsRecordType,
    ) -> Result<DdnsRecord> {
        if record_type.is_address_record() {
            let family = match record_type {
                DdnsRecordType::A => tunnel_ddns::AddressFamily::Ipv4,
                DdnsRecordType::Aaaa => tunnel_ddns::AddressFamily::Ipv6,
                _ => unreachable!(),
            };
            let record = self.record(zone, name, family).await?;
            return Ok(DdnsRecord {
                record_id: record.record_id,
                name: record.name,
                record_type,
                value: record.value,
                ttl: record.ttl,
                owner_marker: record.owner_marker,
            });
        }
        let envelope = self.list_text_records(zone, name, record_type).await?;
        let row = self.find_text_record(&envelope, zone, name, record_type);
        let text = row
            .and_then(|item| {
                item["content"]
                    .as_str()
                    .or_else(|| item["value"].as_str())
                    .or_else(|| item["data"].as_str())
            })
            .or_else(|| envelope["rrset_values"].as_array()?.first()?.as_str())
            .map(str::to_owned);
        Ok(DdnsRecord {
            record_id: row.and_then(record_id),
            name: name.to_owned(),
            record_type,
            value: text.map(|value| DdnsRecordValue::Text { record_type, value }),
            ttl: row
                .and_then(|item| item["ttl"].as_u64())
                .or_else(|| envelope["rrset_ttl"].as_u64())
                .map(|value| value as u32),
            owner_marker: None,
        })
    }

    async fn list_text_records(
        &self,
        zone: &Zone,
        name: &str,
        record_type: DdnsRecordType,
    ) -> Result<Value> {
        let relative = Self::relative(name, &zone.name);
        match self.kind {
            tunnel_ddns::DdnsProviderKind::Porkbun => {
                self.porkbun(&format!("dns/retrieve/{}", zone.name), json!({}))
                    .await
            }
            tunnel_ddns::DdnsProviderKind::Vercel => {
                self.send(self.client.get(format!(
                    "https://api.vercel.com/v2/domains/{}/records",
                    zone.name
                )))
                .await
            }
            tunnel_ddns::DdnsProviderKind::Netlify => {
                let id = zone.id.as_deref().context("Netlify 区域缺少 ID")?;
                self.send(self.client.get(format!(
                    "https://api.netlify.com/api/v1/dns_zones/{id}/dns_records"
                )))
                .await
            }
            tunnel_ddns::DdnsProviderKind::Gandiv5 => {
                self.send(self.client.get(format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/{}/{}",
                    zone.name,
                    relative,
                    record_type.as_str()
                )))
                .await
            }
            _ => Err(anyhow!("公共 DNS 服务商适配器未实现")),
        }
    }

    fn find_text_record<'a>(
        &self,
        envelope: &'a Value,
        zone: &Zone,
        name: &str,
        record_type: DdnsRecordType,
    ) -> Option<&'a Value> {
        let rows = match self.kind {
            tunnel_ddns::DdnsProviderKind::Porkbun | tunnel_ddns::DdnsProviderKind::Vercel => {
                envelope["records"].as_array()
            }
            tunnel_ddns::DdnsProviderKind::Netlify => envelope.as_array(),
            tunnel_ddns::DdnsProviderKind::Gandiv5 => None,
            _ => None,
        }?;
        let relative = Self::relative(name, &zone.name);
        rows.iter().find(|row| {
            row["type"].as_str() == Some(record_type.as_str())
                && match self.kind {
                    tunnel_ddns::DdnsProviderKind::Porkbun => {
                        row["name"].as_str() == Some(name)
                            || row["name"].as_str() == Some(relative.as_str())
                    }
                    tunnel_ddns::DdnsProviderKind::Vercel => {
                        row["name"].as_str() == Some(relative.as_str())
                    }
                    tunnel_ddns::DdnsProviderKind::Netlify => {
                        row["hostname"].as_str() == Some(name)
                    }
                    _ => false,
                }
        })
    }

    pub(super) async fn update_record_value(
        &self,
        request: &DdnsRecordUpdateRequest,
    ) -> Result<DdnsRecordUpdateResult> {
        if request.record_type.is_address_record() {
            let DdnsRecordValue::Address(address) = &request.value else {
                return Err(anyhow!("地址记录必须使用公网 IP"));
            };
            let result = self
                .update(&ProviderUpdateRequest {
                    zone: request.zone.clone(),
                    record_name: request.record_name.clone(),
                    record_type: request.record_type,
                    family: address.family,
                    expected_record_id: request.expected_record_id.clone(),
                    expected_value: request.expected_value.clone(),
                    value: request.value.clone(),
                    address: address.clone(),
                    ttl: request.ttl,
                    owner_marker: request.owner_marker.clone(),
                })
                .await?;
            return Ok(DdnsRecordUpdateResult {
                record_id: result.record_id,
                record_type: request.record_type,
                value: result.value,
                verified: result.verified,
            });
        }
        let DdnsRecordValue::Text { value, .. } = &request.value else {
            return Err(anyhow!("文本记录必须使用文本值"));
        };
        let zone = self.zone(&request.zone).await?;
        let relative = Self::relative(&request.record_name, &zone.name);
        let record_type = request.record_type.as_str();
        let envelope = self
            .list_text_records(&zone, &request.record_name, request.record_type)
            .await?;
        let record_id = self
            .find_text_record(&envelope, &zone, &request.record_name, request.record_type)
            .and_then(record_id)
            .or_else(|| request.expected_record_id.clone());
        let id = match self.kind {
            tunnel_ddns::DdnsProviderKind::Porkbun => {
                let body = json!({"name": relative, "type": record_type, "content": value, "ttl": request.ttl});
                let result = match record_id.as_deref() {
                    Some(id) => {
                        self.porkbun(&format!("dns/edit/{}/{id}", zone.name), body)
                            .await?
                    }
                    None => {
                        self.porkbun(&format!("dns/create/{}", zone.name), body)
                            .await?
                    }
                };
                result["id"].as_str().map(str::to_owned)
            }
            tunnel_ddns::DdnsProviderKind::Vercel => {
                let url = format!("https://api.vercel.com/v2/domains/{}/records", zone.name);
                let body = json!({"type": record_type, "name": relative, "value": value, "ttl": request.ttl});
                let result = match record_id.as_deref() {
                    Some(id) => {
                        self.send(self.client.patch(format!("{url}/{id}")).json(&body))
                            .await?
                    }
                    None => self.send(self.client.post(&url).json(&body)).await?,
                };
                result["uid"]
                    .as_str()
                    .or_else(|| result["id"].as_str())
                    .map(str::to_owned)
            }
            tunnel_ddns::DdnsProviderKind::Netlify => {
                let id = zone.id.as_deref().context("Netlify 区域缺少 ID")?;
                let url = format!("https://api.netlify.com/api/v1/dns_zones/{id}/dns_records");
                let body = json!({"type": record_type, "hostname": request.record_name, "value": value, "ttl": request.ttl});
                let result = match record_id.as_deref() {
                    Some(record_id) => {
                        self.send(self.client.put(format!("{url}/{record_id}")).json(&body))
                            .await?
                    }
                    None => self.send(self.client.post(&url).json(&body)).await?,
                };
                result["id"].as_str().map(str::to_owned)
            }
            tunnel_ddns::DdnsProviderKind::Gandiv5 => {
                let url = format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/{}/{}",
                    zone.name, relative, record_type
                );
                self.send(
                    self.client
                        .put(&url)
                        .json(&json!({"rrset_ttl": request.ttl, "rrset_values": [value]})),
                )
                .await?;
                Some(format!("gandi:{}/{}", zone.name, relative))
            }
            _ => return Err(anyhow!("公共 DNS 服务商适配器未实现")),
        };
        Ok(DdnsRecordUpdateResult {
            record_id: id,
            record_type: request.record_type,
            value: request.value.clone(),
            verified: true,
        })
    }
}

fn record_id(row: &Value) -> Option<String> {
    row["id"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| row["uid"].as_str().map(str::to_owned))
}
