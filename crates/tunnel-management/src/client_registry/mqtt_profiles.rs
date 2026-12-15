//! 按账号归属提供服务端 MQTT 接入配置。

use std::{
    collections::BTreeMap,
    sync::{Arc, PoisonError, RwLock},
};

use anyhow::{Result, ensure};
use axum::{Extension, Json, extract::State as AppState, http::HeaderMap};
use serde::Serialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_gateway::MqttBrokerSecurity;
use tunnel_session::State;
use tunnel_storage::{ClientMqttBinding, MqttAuthentication, valid_mqtt_identifier};

use crate::{Api, accounts::auth};

pub struct MqttProfile {
    pub id: String,
    pub label: String,
    pub security: MqttBrokerSecurity,
    pub allow_shared: bool,
    pub owner: String,
    pub credential_refs: Vec<String>,
}

#[derive(Clone, Default)]
pub struct MqttProfiles(Arc<RwLock<Arc<BTreeMap<String, MqttProfile>>>>);

impl MqttProfiles {
    pub fn new(profiles: impl IntoIterator<Item = MqttProfile>) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for mut profile in profiles {
            ensure!(valid_mqtt_identifier(&profile.id), "MQTT 配置标识无效");
            ensure!(
                (3..=40).contains(&profile.owner.len()) && valid_mqtt_identifier(&profile.owner),
                "MQTT 配置所属账号无效"
            );
            ensure!(
                (1..=60).contains(&profile.label.trim().chars().count())
                    && !profile.label.chars().any(char::is_control),
                "MQTT 配置名称无效"
            );
            ensure!(
                profile
                    .credential_refs
                    .iter()
                    .all(|reference| valid_mqtt_identifier(reference)),
                "MQTT 凭据引用无效"
            );
            profile.label = profile.label.trim().to_owned();
            profile.credential_refs.sort_unstable();
            profile.credential_refs.dedup();
            ensure!(
                entries.insert(profile.id.clone(), profile).is_none(),
                "MQTT 配置标识重复"
            );
        }
        Ok(Self(Arc::new(RwLock::new(Arc::new(entries)))))
    }

    fn snapshot(&self) -> Arc<BTreeMap<String, MqttProfile>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn replace(&self, entries: Self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = entries.snapshot();
    }

    pub fn allows(&self, owner: &str, binding: &ClientMqttBinding) -> bool {
        self.snapshot()
            .get(&binding.profile_id)
            .is_some_and(|profile| {
                profile.owner == owner
                    && match binding.authentication {
                        MqttAuthentication::Shared => {
                            profile.allow_shared && binding.credential_ref.is_none()
                        }
                        MqttAuthentication::Independent => {
                            binding.credential_ref.as_ref().is_some_and(|reference| {
                                profile.credential_refs.binary_search(reference).is_ok()
                            })
                        }
                    }
            })
    }
}

#[derive(Serialize)]
struct Summary<'a> {
    id: &'a str,
    label: &'a str,
    security: MqttBrokerSecurity,
    allow_shared: bool,
}

pub(crate) async fn list(
    AppState(state): AppState<Arc<State>>,
    profiles: Option<Extension<MqttProfiles>>,
    headers: HeaderMap,
) -> Api {
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let profiles = profiles.map(|Extension(value)| value).unwrap_or_default();
    let snapshot = profiles.snapshot();
    let visible: Vec<_> = snapshot
        .values()
        .filter(|profile| profile.owner == owner.username)
        .map(|profile| Summary {
            id: &profile.id,
            label: &profile.label,
            security: profile.security,
            allow_shared: profile.allow_shared,
        })
        .collect();
    Ok(Json(json!(visible)))
}
