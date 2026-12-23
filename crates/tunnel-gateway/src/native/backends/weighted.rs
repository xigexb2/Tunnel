//! 原生后端故障转移的角色、优先级和权重排序。

use super::{Backends, Route};
use tunnel_storage::{FailoverRole, NativeFailoverPolicy};

#[derive(Clone, Copy, Eq, PartialEq)]
struct CandidateProfile {
    role: u8,
    priority: u16,
    weight: u16,
}

impl Backends {
    /// 按主用、备用、备份角色和优先级排列候选目标。
    pub(super) fn order_candidates(
        &self,
        route: &Route,
        candidates: &mut [usize],
        policy: &NativeFailoverPolicy,
    ) {
        candidates.sort_by_key(|&index| {
            let profile = self.candidate_profile(route, index, policy);
            (profile.role, profile.priority, index)
        });
    }

    /// 在同一角色和优先级内按权重排列目标，保证每次连接只尝试每个目标一次。
    pub(super) fn order_weighted(
        &self,
        route: &Route,
        candidates: &mut [usize],
        cursor: usize,
        policy: &NativeFailoverPolicy,
    ) {
        let mut start = 0;
        while start < candidates.len() {
            let profile = self.candidate_profile(route, candidates[start], policy);
            let mut end = start + 1;
            while end < candidates.len() {
                let next = self.candidate_profile(route, candidates[end], policy);
                if next.role != profile.role || next.priority != profile.priority {
                    break;
                }
                end += 1;
            }
            self.order_weighted_group(route, &mut candidates[start..end], cursor, policy);
            start = end;
        }
    }

    /// 使用虚拟槽位计算环形距离，避免按权重复制候选目标造成额外内存和尝试次数。
    fn order_weighted_group(
        &self,
        route: &Route,
        candidates: &mut [usize],
        cursor: usize,
        policy: &NativeFailoverPolicy,
    ) {
        if candidates.len() < 2 {
            return;
        }
        let mut slots = 0_u64;
        let mut entries = Vec::with_capacity(candidates.len());
        for &index in candidates.iter() {
            let begin = slots;
            slots += u64::from(self.candidate_profile(route, index, policy).weight);
            entries.push((index, begin, slots));
        }
        if slots == 0 {
            return;
        }
        let offset = (cursor as u64) % slots;
        entries.sort_by_key(|&(index, begin, end)| {
            let distance = if offset < begin {
                begin - offset
            } else if offset < end {
                0
            } else {
                slots - offset + begin
            };
            (distance, index)
        });
        for (candidate, (index, _, _)) in candidates.iter_mut().zip(entries) {
            *candidate = index;
        }
    }

    fn candidate_profile(
        &self,
        route: &Route,
        index: usize,
        policy: &NativeFailoverPolicy,
    ) -> CandidateProfile {
        let (provider, target) = if index == 0 {
            (
                route.mapping.provider.as_str(),
                route.mapping.target.parse().ok(),
            )
        } else {
            let member = &self.extra[index - 1];
            (member.provider.as_str(), Some(member.target))
        };
        let member = target.and_then(|target| policy.member(provider, target));
        let (role, priority, weight) = member.map_or((0_u8, 100, 1), |item| {
            let role = match item.role {
                FailoverRole::Primary => 0,
                FailoverRole::Standby => 1,
                FailoverRole::Backup => 2,
            };
            (role, item.priority, item.weight.max(1))
        });
        CandidateProfile {
            role,
            priority,
            weight,
        }
    }
}
