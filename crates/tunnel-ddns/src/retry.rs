//! DDNS 失败分类和有界退避决策。

use serde::{Deserialize, Serialize};

/// 服务商操作失败的重试分类。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryClass {
    Success,
    Temporary,
    RateLimited,
    Conflict,
    InvalidCredentials,
    Permanent,
}

/// 重试决策结果。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RetryDecision {
    pub retry: bool,
    pub delay_secs: u64,
}

/// 有界指数退避策略。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RetryPolicy {
    pub maximum_attempts: u16,
    pub initial_delay_secs: u64,
    pub maximum_delay_secs: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            maximum_attempts: 8,
            initial_delay_secs: 10,
            maximum_delay_secs: 3_600,
        }
    }
}

impl RetryPolicy {
    /// 根据错误分类和当前尝试次数计算下一次执行时间。
    pub fn decide(self, class: RetryClass, attempt: u16) -> RetryDecision {
        if !matches!(class, RetryClass::Temporary | RetryClass::RateLimited)
            || attempt >= self.maximum_attempts
        {
            return RetryDecision {
                retry: false,
                delay_secs: 0,
            };
        }
        let shift = u32::from(attempt.saturating_sub(1)).min(10);
        let factor = 1_u64 << shift;
        RetryDecision {
            retry: true,
            delay_secs: self
                .initial_delay_secs
                .saturating_mul(factor)
                .min(self.maximum_delay_secs),
        }
    }
}
