//! 使用停机维护入口切换原数据卷的签发材料。

use super::Location;
use crate::{DatabaseArgs, run};
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;
use tunnel_storage::maintenance;

#[derive(Args)]
pub(crate) struct ManagedPkiArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    /// 经离线签发的在线 PKI 目录，包含 root.pem、issuer.pem、issuer.key。
    #[arg(long, value_name = "DIR")]
    candidate: PathBuf,
    /// 当前服务使用的网关域名或 IP，用于验证候选服务端证书。
    #[arg(long, value_parser = run::gateway_host)]
    host: String,
}

pub(crate) async fn migrate_managed_pki(args: ManagedPkiArgs) -> Result<()> {
    let data = args.database.data.resolve()?;
    let location = Location::resolve(args.database, true).await?;
    let migration = maintenance::replace_managed_pki(location.endpoint(), |binding| {
        run::publish_migrated_pki(data, args.candidate, args.host, binding)
    })
    .await?;
    println!(
        "原托管材料代次 [{}]，当前托管材料代次 [{}]",
        migration.previous_digest, migration.active_digest
    );
    Ok(())
}
