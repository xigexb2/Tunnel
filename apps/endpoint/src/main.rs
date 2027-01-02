//! Endpoint 独立程序入口。

#![forbid(unsafe_code)]

use anyhow::Result;
use clap::Parser;

mod config;
mod ingress;
mod runtime;
mod security;

#[tokio::main]
async fn main() -> Result<()> {
    let args = config::Args::parse();
    let default_log_path = args.data_path.join("logs");
    let log =
        args.log
            .init_best_effort("endpoint.log", true, Some(&default_log_path), |directory| {
                Ok(directory.to_owned())
            })?;
    let identity = args.identity_config().await?;
    let mqtt = args.mqtt_options().await?;
    let relay = if mqtt.is_some() {
        None
    } else {
        Some(args.relay_options()?)
    };
    if args.verify {
        identity.verify().await?.map(|_| ()).unwrap_or_else(|| {
            tracing::info!("Endpoint 身份材料有效，但尚未完成首次签发");
        });
        return log.finish(Ok(()));
    }
    log.finish(runtime::run(identity, args.gateway()?, relay, mqtt).await)
}
