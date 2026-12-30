//! DDNS 领域模型和调度决策。网络访问与数据库持久化由上层适配器负责。

mod adapters;
mod address;
mod fallback;
mod model;
mod probe;
mod provider;
mod record;
mod retry;
mod scheduler;

pub use adapters::{
    AliDnsProvider, AliDnsSettings, ProviderCredentials, Route53Provider, Route53Settings,
    WebhookProvider, WebhookSettings, build_provider,
};
pub use address::{AddressFamily, ObservedAddress, normalize_address};
pub use fallback::{ClientFallbackCoordinator, ExecutionOwner, FallbackState};
pub use model::{
    DdnsMode, DdnsState, DdnsTask, DdnsTaskState, ProbeId, ProbeObservation, UpdateDecision,
    compact_samples, decide_update, valid_credential_id,
};
pub use probe::{EchoResponse, ProbePlan, consensus, validate_probe_url};
pub use provider::{
    DdnsProvider, DdnsProviderKind, DdnsRecord, DdnsRecordUpdateRequest, DdnsRecordUpdateResult,
    ProviderRecord, ProviderUpdateRequest, ProviderUpdateResult, apply_update, apply_value_update,
};
pub use record::{DdnsRecordType, DdnsRecordValue};
pub use retry::{RetryClass, RetryDecision, RetryPolicy};
pub use scheduler::{DdnsScheduler, SchedulerConfig, SchedulerLease, retry_delay};
