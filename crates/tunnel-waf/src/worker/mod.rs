//! 独立 WAF worker 的本地协议与客户端。

mod client;
mod protocol;
mod server;

pub use client::WorkerClient;
pub use protocol::{WorkerCommand, WorkerDecision, WorkerReply, WorkerRequest, WorkerResponse};
pub use server::WorkerServer;

pub(crate) use protocol::PROTOCOL_VERSION;
#[cfg(any(unix, windows))]
pub(crate) use protocol::{read_frame, write_frame};
