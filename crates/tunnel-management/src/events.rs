//! 提供按账号隔离的管理快照流。

mod device_logs;

use crate::{
    ApiError, ClientIp, LoginIpBans,
    accounts::auth,
    client_registry,
    mappings::{can_read_header_values, list_for_account},
    status,
};
use axum::{
    Extension, Router,
    extract::State as AppState,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::get,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Interval, MissedTickBehavior, interval, timeout},
};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use uuid::Uuid;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(4);
const CACHE_LIFETIME: Duration = Duration::from_secs(2);
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(6);
const STREAM_LIFETIME: Duration = Duration::from_secs(300);
const SNAPSHOT_LIMIT: usize = 512 * 1024;
const LAST_EVENT_ID: &str = "last-event-id";

#[derive(Default)]
struct CachedSnapshot {
    values: [Option<(Instant, Arc<str>)>; 2],
}

struct Scope {
    owner: String,
    slots: Arc<Semaphore>,
    snapshot: tokio::sync::Mutex<CachedSnapshot>,
}

struct Limits {
    all: Arc<Semaphore>,
    scopes: Mutex<HashMap<String, Weak<Scope>>>,
    epoch: Uuid,
    sequence: AtomicU64,
}

struct Subscription {
    _global: OwnedSemaphorePermit,
    _scope: OwnedSemaphorePermit,
    scope: Arc<Scope>,
}

impl Limits {
    fn subscribe(&self, owner: String) -> Result<Subscription, ApiError> {
        let exhausted = || ApiError(StatusCode::TOO_MANY_REQUESTS, "实时连接已达上限");
        let global = self
            .all
            .clone()
            .try_acquire_owned()
            .map_err(|_| exhausted())?;
        let mut scopes = self
            .scopes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scopes.retain(|_, scope| scope.strong_count() > 0);
        let scope = scopes
            .get(&owner)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let scope = Arc::new(Scope {
                    owner: owner.clone(),
                    slots: Arc::new(Semaphore::new(8)),
                    snapshot: tokio::sync::Mutex::default(),
                });
                scopes.insert(owner, Arc::downgrade(&scope));
                scope
            });
        Ok(Subscription {
            _global: global,
            _scope: scope
                .slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| exhausted())?,
            scope,
        })
    }

    fn cursor(&self) -> String {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        format!("{}:{sequence}", self.epoch)
    }
}

#[derive(Serialize)]
struct Snapshot {
    status: Value,
    clients: Value,
    mappings: Value,
}

struct ConsoleStream {
    compat: Option<Extension<crate::compat_clients::CompatClients>>,
    permissions: crate::RolePermissions,
    subscription: Subscription,
    limits: Arc<Limits>,
    state: Arc<State>,
    native: Arc<NativeIngress>,
    headers: HeaderMap,
    client_ip: IpAddr,
    bans: LoginIpBans,
    interval: Interval,
    deadline: Instant,
    previous: Option<Arc<str>>,
    resumed: bool,
    ended: bool,
}

impl ConsoleStream {
    async fn sample(&self) -> Result<Arc<str>, ApiError> {
        let _guard = self.state.mapping_gate.read().await;
        crate::role_permissions::authorize(
            &self.permissions,
            &self.state,
            &self.headers,
            "/api/v1/events",
            &axum::http::Method::GET,
        )
        .await?;
        // 先核对本连接权限，再读取同一资源归属的快照缓存。
        let account = auth(&self.state, &self.headers, Permission::Read).await?;
        if account.username != self.subscription.scope.owner {
            return Err(ApiError(StatusCode::FORBIDDEN, "管理会话账号已变更"));
        }
        let may_read = can_read_header_values(&self.permissions, &account).await;
        let mut cache = self.subscription.scope.snapshot.lock().await;
        // 按请求头值的查看权限区分缓存，避免复用先前更高权限的快照。
        let entry = &mut cache.values[usize::from(may_read)];
        if let Some((sampled, data)) = entry
            && sampled.elapsed() < CACHE_LIFETIME
        {
            return Ok(data.clone());
        }
        let (status, clients, mappings) = tokio::try_join!(
            status(
                AppState(self.state.clone()),
                Extension(self.native.clone()),
                self.headers.clone()
            ),
            client_registry::options(
                AppState(self.state.clone()),
                self.compat.clone(),
                self.headers.clone()
            ),
            list_for_account(&self.state, &self.native, &account.username, may_read),
        )?;
        let snapshot = Snapshot {
            status: status.0,
            clients: clients.0,
            mappings: mappings.0,
        };
        let encoded = serde_json::to_string(&snapshot).map_err(crate::failure)?;
        if encoded.len() > SNAPSHOT_LIMIT {
            return Err(ApiError(
                StatusCode::PAYLOAD_TOO_LARGE,
                "管理快照超出实时传输上限",
            ));
        }
        let encoded: Arc<str> = encoded.into();
        *entry = Some((Instant::now(), encoded.clone()));
        Ok(encoded)
    }

    async fn next(&mut self) -> Option<Event> {
        if self.ended {
            return None;
        }
        self.interval.tick().await;
        if Instant::now() >= self.deadline || self.bans.locked_until(self.client_ip).is_some() {
            return None;
        }
        let sample = timeout(SAMPLE_TIMEOUT, self.sample()).await;
        if self.bans.locked_until(self.client_ip).is_some() {
            return None;
        }
        match sample {
            Ok(Ok(encoded)) if self.previous.as_ref() != Some(&encoded) => {
                let name = if self.previous.is_none() && self.resumed {
                    "reset"
                } else {
                    "snapshot"
                };
                let event = Event::default()
                    .event(name)
                    .id(self.limits.cursor())
                    .data(&encoded);
                self.previous = Some(encoded);
                Some(event)
            }
            Ok(Ok(_)) => Some(Event::default().event("current").data("{}")),
            Ok(Err(ApiError(status, _)))
                if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) =>
            {
                self.ended = true;
                Some(
                    Event::default()
                        .event("access_changed")
                        .data(status.as_u16().to_string()),
                )
            }
            Ok(Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, _))) => {
                self.ended = true;
                Some(Event::default().event("snapshot_limit").data("{}"))
            }
            Err(_) | Ok(Err(_)) => None,
        }
    }
}

pub(super) fn router() -> Router<Arc<State>> {
    let limits = Limits {
        all: Arc::new(Semaphore::new(96)),
        scopes: Mutex::default(),
        epoch: Uuid::new_v4(),
        sequence: AtomicU64::new(1),
    };
    Router::new()
        .route("/api/v1/events", get(events))
        .route(
            "/api/v1/clients/{client}/logs/events",
            get(device_logs::events),
        )
        .layer(Extension(Arc::new(limits)))
}

async fn events(
    AppState(state): AppState<Arc<State>>,
    compat: Option<Extension<crate::compat_clients::CompatClients>>,
    Extension(permissions): Extension<crate::RolePermissions>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(limits): Extension<Arc<Limits>>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let account = auth(&state, &headers, Permission::Read).await?;
    let subscription = limits.subscribe(account.username)?;
    let resumed = headers
        .get(LAST_EVENT_ID)
        .is_some_and(|value| !value.is_empty());
    let mut interval = interval(SAMPLE_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let stream = ConsoleStream {
        compat,
        permissions,
        subscription,
        limits,
        state,
        native,
        headers,
        client_ip,
        bans,
        interval,
        deadline: Instant::now() + STREAM_LIFETIME,
        previous: None,
        resumed,
        ended: false,
    };
    let events = futures_util::stream::unfold(stream, |mut stream| async move {
        let event = stream.next().await?;
        Some((Ok::<_, Infallible>(event), stream))
    });
    let mut response = Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(12)))
        .into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(response)
}
