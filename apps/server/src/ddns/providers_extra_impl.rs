//! 公共 REST 服务商的适配器 trait 实现。

use super::{providers_extra::ExtraProvider, providers_extra_values};
use anyhow::{Result, anyhow};
use std::{future::Future, pin::Pin};
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsProviderKind, DdnsRecordType, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};

impl DdnsProvider for ExtraProvider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>> {
        Box::pin(async move {
            match self.kind {
                DdnsProviderKind::Digitalocean => self.read_digitalocean(zone, name, family).await,
                DdnsProviderKind::Linode => self.read_linode(zone, name, family).await,
                DdnsProviderKind::Vultr => self.read_vultr(zone, name, family).await,
                DdnsProviderKind::Godaddyv3 => self.read_godaddy(zone, name, family).await,
                _ => Err(anyhow!("DDNS 服务商适配器未实现")),
            }
        })
    }

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderUpdateResult>> + Send + 'a>> {
        Box::pin(async move {
            match self.kind {
                DdnsProviderKind::Digitalocean => self.update_digitalocean(request).await,
                DdnsProviderKind::Linode => self.update_linode(request).await,
                DdnsProviderKind::Vultr => self.update_vultr(request).await,
                DdnsProviderKind::Godaddyv3 => self.update_godaddy(request).await,
                _ => Err(anyhow!("DDNS 服务商适配器未实现")),
            }
        })
    }

    fn delete_record<'a>(
        &'a self,
        _record: &'a ProviderRecord,
        _owner_marker: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async { Err(anyhow!("DDNS 删除操作需要在管理端显式执行")) })
    }

    fn read_value<'a>(
        &'a self,
        zone: &'a str,
        name: &'a str,
        record_type: DdnsRecordType,
    ) -> Pin<Box<dyn Future<Output = Result<tunnel_ddns::DdnsRecord>> + Send + 'a>> {
        Box::pin(providers_extra_values::read(self, zone, name, record_type))
    }

    fn update_value<'a>(
        &'a self,
        request: &'a tunnel_ddns::DdnsRecordUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<tunnel_ddns::DdnsRecordUpdateResult>> + Send + 'a>>
    {
        Box::pin(providers_extra_values::update(self, request))
    }
}
