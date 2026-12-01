//! 凭据、映射与网关节点的历史计量，以及流量批次内容校验。

use super::Sample;

pub(crate) const FLOW_ATTRIBUTION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_attributed_history (
    period VARCHAR(8) NOT NULL, owner VARCHAR(40) NOT NULL, dimension VARCHAR(12) NOT NULL,
    resource VARCHAR(128) NOT NULL, bucket BIGINT NOT NULL,
    bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    datagrams_up BIGINT NOT NULL, datagrams_down BIGINT NOT NULL,
    PRIMARY KEY(period,dimension,bucket,owner,resource)
);
CREATE TABLE IF NOT EXISTS flow_batch_digests (
    id VARCHAR(36) PRIMARY KEY, digest VARCHAR(64) NOT NULL,
    journal_source VARCHAR(36) NOT NULL, sampled_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS flow_retention (
    slot BIGINT PRIMARY KEY, minute_before BIGINT NOT NULL,
    hour_before BIGINT NOT NULL, day_before BIGINT NOT NULL, pending BIGINT NOT NULL
);
CREATE INDEX flow_history_time ON flow_history(period,bucket,owner,device);
CREATE INDEX flow_direct_history_time ON flow_direct_history(period,bucket,owner,device);
CREATE INDEX flow_attributed_history_time ON flow_attributed_history(period,bucket,owner,dimension,resource);
CREATE INDEX flow_batches_sampled ON flow_batches(sampled_at,id);
"#;

pub type AttributedSample = (String, String, String, Sample);
