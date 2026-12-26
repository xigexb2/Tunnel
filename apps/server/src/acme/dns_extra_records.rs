//! 公共 DNS 服务商的 TXT 记录读写实现。

use super::super::dns::{DnsFuture, DnsProvider, TxtLease};
use super::{ExtraDns, Kind, lease};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};

impl ExtraDns {
    async fn upsert(&self, name: &str, value: &str, ttl: u32) -> Result<TxtLease> {
        let zone = self.zone(name).await?;
        let rr = Self::record_name(name, &zone.name);
        match self.kind {
            Kind::Godaddy => {
                let url = format!(
                    "https://api.godaddy.com/v1/domains/{}/records/TXT/{rr}",
                    zone.name
                );
                let records = self.send(self.client.get(&url)).await?;
                if records
                    .as_array()
                    .is_some_and(|rows| rows.iter().any(|row| row["data"].as_str() == Some(value)))
                {
                    return Ok(lease(name, value, None, false));
                }
                let mut records = records.as_array().cloned().unwrap_or_default();
                records.push(json!({"data": value, "ttl": ttl}));
                self.send(self.client.put(&url).json(&records)).await?;
                Ok(lease(name, value, None, true))
            }
            Kind::Porkbun => {
                let listed = self
                    .porkbun(&format!("dns/retrieve/{}", zone.name), json!({}))
                    .await?;
                if let Some(row) = listed["records"].as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some("TXT")
                            && (row["name"].as_str() == Some(name)
                                || row["name"].as_str() == Some(rr.as_str()))
                            && row["content"].as_str() == Some(value)
                    })
                }) {
                    return Ok(lease(
                        name,
                        value,
                        row["id"].as_str().map(str::to_owned),
                        false,
                    ));
                }
                let created = self
                    .porkbun(
                        &format!("dns/create/{}", zone.name),
                        json!({"name": rr, "type": "TXT", "content": value, "ttl": ttl}),
                    )
                    .await?;
                Ok(lease(
                    name,
                    value,
                    created["id"].as_str().map(str::to_owned),
                    true,
                ))
            }
            Kind::Vercel => {
                let url = format!("https://api.vercel.com/v2/domains/{}/records", zone.name);
                let listed = self.send(self.client.get(&url)).await?;
                if let Some(row) = listed["records"].as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some("TXT")
                            && row["name"].as_str() == Some(rr.as_str())
                            && row["value"].as_str() == Some(value)
                    })
                }) {
                    return Ok(lease(
                        name,
                        value,
                        row["id"].as_str().map(str::to_owned),
                        false,
                    ));
                }
                let created = self
                    .send(
                        self.client
                            .post(&url)
                            .json(&json!({"type":"TXT", "name":rr, "value":value, "ttl":ttl})),
                    )
                    .await?;
                Ok(lease(
                    name,
                    value,
                    created["uid"]
                        .as_str()
                        .or_else(|| created["id"].as_str())
                        .map(str::to_owned),
                    true,
                ))
            }
            Kind::Netlify => {
                let id = zone
                    .id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Netlify 区域缺少 ID"))?;
                let url = format!("https://api.netlify.com/api/v1/dns_zones/{id}/dns_records");
                let listed = self.send(self.client.get(&url)).await?;
                if let Some(row) = listed.as_array().and_then(|rows| {
                    rows.iter().find(|row| {
                        row["type"].as_str() == Some("TXT")
                            && row["hostname"].as_str() == Some(name)
                            && row["value"].as_str() == Some(value)
                    })
                }) {
                    return Ok(lease(
                        name,
                        value,
                        row["id"].as_str().map(str::to_owned),
                        false,
                    ));
                }
                let created = self
                    .send(
                        self.client.post(&url).json(
                            &json!({"type":"TXT", "hostname":name, "value":value, "ttl":ttl}),
                        ),
                    )
                    .await?;
                Ok(lease(
                    name,
                    value,
                    created["id"].as_str().map(str::to_owned),
                    true,
                ))
            }
            Kind::Gandi => {
                let url = format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/records/{}/TXT",
                    zone.name, rr
                );
                let listed = self.send(self.client.get(&url)).await?;
                let values = listed["rrset_values"]
                    .as_array()
                    .or_else(|| listed["values"].as_array());
                if values.is_some_and(|rows| rows.iter().any(|row| row.as_str() == Some(value))) {
                    return Ok(lease(name, value, None, false));
                }
                let mut values = values
                    .map(|rows| {
                        rows.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                values.push(value.to_owned());
                self.send(
                    self.client
                        .put(&url)
                        .json(&json!({"rrset_ttl":ttl, "rrset_values":values})),
                )
                .await?;
                Ok(lease(name, value, None, true))
            }
        }
    }

    async fn remove(&self, lease: &TxtLease) -> Result<()> {
        if !lease.owned {
            return Ok(());
        }
        let zone = self.zone(&lease.name).await?;
        let rr = Self::record_name(&lease.name, &zone.name);
        match self.kind {
            Kind::Godaddy => {
                let url = format!(
                    "https://api.godaddy.com/v1/domains/{}/records/TXT/{rr}",
                    zone.name
                );
                let listed = self.send(self.client.get(&url)).await?;
                let values = listed
                    .as_array()
                    .map(|rows| {
                        rows.iter()
                            .filter(|row| row["data"].as_str() != Some(lease.value.as_str()))
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                self.send(self.client.put(&url).json(&values)).await?;
            }
            Kind::Porkbun => {
                if let Some(id) = lease.record_id.as_deref() {
                    self.porkbun(&format!("dns/delete/{}/{}", zone.name, id), json!({}))
                        .await?;
                }
            }
            Kind::Vercel => {
                if let Some(id) = lease.record_id.as_deref() {
                    self.send(self.client.delete(format!(
                        "https://api.vercel.com/v2/domains/{}/records/{id}",
                        zone.name
                    )))
                    .await?;
                }
            }
            Kind::Netlify => {
                if let (Some(zone_id), Some(id)) = (zone.id.as_deref(), lease.record_id.as_deref())
                {
                    self.send(self.client.delete(format!("https://api.netlify.com/api/v1/dns_zones/{zone_id}/dns_records/{id}")).json(&json!({}))).await?;
                }
            }
            Kind::Gandi => {
                let url = format!(
                    "https://api.gandi.net/v5/livedns/domains/{}/records/{}/TXT",
                    zone.name, rr
                );
                let listed = self.send(self.client.get(&url)).await?;
                let values = listed["rrset_values"]
                    .as_array()
                    .or_else(|| listed["values"].as_array())
                    .map(|rows| {
                        rows.iter()
                            .filter_map(Value::as_str)
                            .filter(|item| *item != lease.value)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                self.send(
                    self.client
                        .put(&url)
                        .json(&json!({"rrset_ttl":300, "rrset_values":values})),
                )
                .await?;
            }
        }
        Ok(())
    }
}

impl DnsProvider for ExtraDns {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(self.upsert(name, value, ttl))
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(self.remove(lease))
    }
}
