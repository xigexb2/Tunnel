//! 公共服务商的记录查询和更新实现。

use super::{PublicProvider, Zone, record_from, result};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tunnel_ddns::{
    AddressFamily, DdnsProviderKind, ProviderRecord, ProviderUpdateRequest, ProviderUpdateResult,
};

impl PublicProvider {
    pub(super) async fn record(
        &self,
        zone: &Zone,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let record_type = family.record_type();
        let value = match self.kind {
            DdnsProviderKind::Porkbun => {
                self.porkbun(&format!("dns/retrieve/{}", zone.name), json!({}))
                    .await?
            }
            DdnsProviderKind::Vercel => {
                self.send(self.client.get(format!(
                    "https://api.vercel.com/v2/domains/{}/records",
                    zone.name
                )))
                .await?
            }
            DdnsProviderKind::Netlify => {
                let id = zone.id.as_deref().context("Netlify 区域缺少 ID")?;
                self.send(self.client.get(format!(
                    "https://api.netlify.com/api/v1/dns_zones/{id}/dns_records"
                )))
                .await?
            }
            DdnsProviderKind::Gandiv5 => {
                self.send(self.client.get(format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/{}/{}",
                    zone.name,
                    Self::relative(name, &zone.name),
                    record_type
                )))
                .await?
            }
            _ => return Err(anyhow!("公共 DNS 服务商适配器未实现")),
        };
        let row = match self.kind {
            DdnsProviderKind::Porkbun => value["records"].as_array().and_then(|rows| {
                rows.iter().find(|row| {
                    row["type"].as_str() == Some(record_type)
                        && (row["name"].as_str() == Some(name)
                            || row["name"].as_str()
                                == Some(Self::relative(name, &zone.name).as_str()))
                })
            }),
            DdnsProviderKind::Vercel => value["records"].as_array().and_then(|rows| {
                rows.iter().find(|row| {
                    row["type"].as_str() == Some(record_type)
                        && row["name"].as_str() == Some(Self::relative(name, &zone.name).as_str())
                })
            }),
            DdnsProviderKind::Netlify => value.as_array().and_then(|rows| {
                rows.iter().find(|row| {
                    row["type"].as_str() == Some(record_type)
                        && row["hostname"].as_str() == Some(name)
                })
            }),
            DdnsProviderKind::Gandiv5 => None,
            _ => None,
        };
        Ok(record_from(row, &value, name, family))
    }

    pub(super) async fn update(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.zone).await?;
        let record_type = request.family.record_type();
        let relative = Self::relative(&request.record_name, &zone.name);
        match self.kind {
            DdnsProviderKind::Porkbun => {
                let listed = self
                    .porkbun(&format!("dns/retrieve/{}", zone.name), json!({}))
                    .await?;
                let row = listed["records"].as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some(record_type)
                            && (row["name"].as_str() == Some(request.record_name.as_str())
                                || row["name"].as_str() == Some(relative.as_str()))
                    })
                });
                let body = json!({
                    "name": relative,
                    "type": record_type,
                    "content": request.address.address.to_string(),
                    "ttl": request.ttl,
                });
                let value = if let Some(id) = row.and_then(|row| row["id"].as_str()) {
                    self.porkbun(&format!("dns/edit/{}/{id}", zone.name), body)
                        .await?
                } else {
                    self.porkbun(&format!("dns/create/{}", zone.name), body)
                        .await?
                };
                return Ok(result(request, value["id"].as_str().map(str::to_owned)));
            }
            DdnsProviderKind::Vercel => {
                let url = format!("https://api.vercel.com/v2/domains/{}/records", zone.name);
                let listed = self.send(self.client.get(&url)).await?;
                let row = listed["records"].as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some(record_type)
                            && row["name"].as_str() == Some(relative.as_str())
                    })
                });
                let body = json!({"type": record_type, "name": relative, "value": request.address.address.to_string(), "ttl": request.ttl});
                let value = if let Some(id) = row.and_then(|row| row["id"].as_str()) {
                    self.send(self.client.patch(format!("{url}/{id}")).json(&body))
                        .await?
                } else {
                    self.send(self.client.post(&url).json(&body)).await?
                };
                return Ok(result(
                    request,
                    value["uid"]
                        .as_str()
                        .or_else(|| value["id"].as_str())
                        .map(str::to_owned),
                ));
            }
            DdnsProviderKind::Netlify => {
                let id = zone.id.as_deref().context("Netlify 区域缺少 ID")?;
                let url = format!("https://api.netlify.com/api/v1/dns_zones/{id}/dns_records");
                let listed = self.send(self.client.get(&url)).await?;
                let row = listed.as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some(record_type)
                            && row["hostname"].as_str() == Some(request.record_name.as_str())
                    })
                });
                let body = json!({"type": record_type, "hostname": request.record_name, "value": request.address.address.to_string(), "ttl": request.ttl});
                let value = if let Some(record_id) = row.and_then(|row| row["id"].as_str()) {
                    self.send(self.client.put(format!("{url}/{record_id}")).json(&body))
                        .await?
                } else {
                    self.send(self.client.post(&url).json(&body)).await?
                };
                return Ok(result(request, value["id"].as_str().map(str::to_owned)));
            }
            DdnsProviderKind::Gandiv5 => {
                let url = format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/{}/{}",
                    zone.name, relative, record_type
                );
                let old = self.send(self.client.get(&url)).await?;
                let old_values = old["rrset_values"]
                    .as_array()
                    .or_else(|| old["values"].as_array())
                    .map(|rows| {
                        rows.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let mut values = old_values;
                if values.is_empty() {
                    values.push(request.address.address.to_string());
                } else {
                    values[0] = request.address.address.to_string();
                }
                self.send(
                    self.client
                        .put(&url)
                        .json(&json!({"rrset_ttl": request.ttl, "rrset_values": values})),
                )
                .await?;
                return Ok(result(
                    request,
                    Some(format!("gandi:{}/{}", zone.name, relative)),
                ));
            }
            _ => {}
        }
        Err(anyhow!("公共 DNS 服务商适配器未实现"))
    }
}
