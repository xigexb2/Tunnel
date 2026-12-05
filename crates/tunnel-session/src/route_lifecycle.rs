//! 映射停止接入和结束存量分别发出信号，排空只持有原代次的存量信号

use crate::{Route, State, Traffic};
use std::{collections::HashSet, mem, sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

/// 同一代路由用于新业务准入与已建立连接的撤销订阅
#[derive(Clone)]
pub struct RouteUse {
    /// 已建立转发收到变更后终止
    pub revoked: watch::Receiver<()>,
    /// 尚未完成建立的转发收到变更后停止接入
    pub admission: watch::Receiver<()>,
}

/// 将当前映射代次和访问设备的授权生命周期绑定
#[derive(Clone)]
pub struct VisitorRoute {
    route: RouteUse,
    visitor: watch::Receiver<()>,
}

impl VisitorRoute {
    /// 在新的业务准备阶段同时核对映射代次、接入状态和访问设备授权。
    pub fn is_current(&self) -> bool {
        [&self.route.revoked, &self.route.admission, &self.visitor]
            .iter()
            .all(|watch| matches!(watch.has_changed(), Ok(false)))
    }

    /// 获取建连阶段监听停止接入的接收者，克隆保留观察进度
    pub fn admission(&self) -> watch::Receiver<()> {
        self.route.admission.clone()
    }

    /// 等待整条映射或本设备被撤权，关闭发送端亦结束等待
    pub async fn cancelled(&mut self) {
        tokio::select! {
            _ = self.route.revoked.changed() => (),
            _ = self.visitor.changed() => (),
        }
    }
}

pub(super) struct Drain {
    cancel: watch::Sender<()>,
    deadline: Instant,
    until: i64,
}

impl Drain {
    fn live(&self, now: Instant) -> bool {
        self.deadline > now && self.cancel.receiver_count() != 0
    }
}

impl Route {
    fn use_route(&self) -> RouteUse {
        RouteUse {
            revoked: self.cancel.subscribe(),
            admission: self.admission.subscribe(),
        }
    }

    fn stop(&mut self) {
        self.admission.send_replace(());
        self.cancel.send_replace(());
        for drain in self.drains.drain(..) {
            drain.cancel.send_replace(());
        }
        self.traffic.p2p.clear();
    }

    fn drain_until(&self, now: Instant) -> Option<i64> {
        self.drains
            .iter()
            .filter(|drain| drain.live(now))
            .map(|drain| drain.until)
            .max()
    }
}

impl State {
    /// 持有映射读锁时登记连接，并获取该映射的计数器。
    pub async fn watch_route(
        &self,
        owner: &str,
        path: &str,
    ) -> (watch::Receiver<()>, Arc<Traffic>) {
        let (route, traffic) = self.watch_route_use(owner, path).await;
        (route.revoked, traffic)
    }

    /// 分别订阅停止接入和撤销现有会话，供支持排空的入口使用。
    pub async fn watch_route_use(&self, owner: &str, path: &str) -> (RouteUse, Arc<Traffic>) {
        let mut routes = self.routes.lock().await;
        let route = routes
            .entry(owner.to_owned())
            .or_default()
            .entry(path.to_owned())
            .or_default();
        (route.use_route(), route.traffic.clone())
    }

    /// 持有映射读锁时登记已认证设备，避免错过刚提交的撤销。
    pub async fn watch_visitor_route(
        &self,
        owner: &str,
        path: &str,
        device: &str,
    ) -> (VisitorRoute, Arc<Traffic>) {
        let mut routes = self.routes.lock().await;
        let route = routes
            .entry(owner.to_owned())
            .or_default()
            .entry(path.to_owned())
            .or_default();
        if !route.visitors.contains_key(device) {
            route
                .visitors
                .retain(|_, sender| sender.receiver_count() != 0);
        }
        let visitor = route
            .visitors
            .entry(device.to_owned())
            .or_default()
            .subscribe();
        (
            VisitorRoute {
                route: route.use_route(),
                visitor,
            },
            route.traffic.clone(),
        )
    }

    /// 单设备撤权覆盖当前和排空代次。
    pub async fn stop_visitor_route(&self, owner: &str, path: &str, device: &str) {
        if let Some(route) = self
            .routes
            .lock()
            .await
            .get_mut(owner)
            .and_then(|routes| routes.get_mut(path))
        {
            route.visitors.remove(device);
        }
    }

    /// 立即停止新接入并关闭该映射所有代次的已建立连接
    pub async fn stop_route(&self, owner: &str, path: &str) {
        self.stop_routes(owner, [path]).await;
    }

    /// 在同一临界区内撤销一组映射的全部代次。
    pub async fn stop_routes<'a>(&self, owner: &str, paths: impl IntoIterator<Item = &'a str>) {
        let mut routes = self.routes.lock().await;
        if let Some(routes) = routes.get_mut(owner) {
            for path in paths {
                if let Some(route) = routes.get_mut(path) {
                    route.stop();
                }
            }
        }
    }

    /// 启动排空时先停住未建成的连接，再将存量信号交给定时任务。
    pub async fn drain_route(&self, owner: &str, path: &str, duration: Duration) -> Option<i64> {
        let mut routes = self.routes.lock().await;
        let route = routes.get_mut(owner)?.get_mut(path)?;
        let now = Instant::now();
        route.drains.retain(|drain| drain.live(now));
        route.admission.send_replace(());
        let cancel = mem::take(&mut route.cancel);
        if cancel.receiver_count() == 0 {
            return route.drain_until(now);
        }
        let deadline = now + duration;
        let until =
            tunnel_pki::now().saturating_add(i64::try_from(duration.as_secs()).unwrap_or(i64::MAX));
        let timer = cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = timer.closed() => (),
                _ = sleep_until(deadline) => { timer.send_replace(()); }
            }
        });
        route.drains.push(Drain {
            cancel,
            deadline,
            until,
        });
        route.drain_until(now)
    }

    /// 查询仍有连接的排空代次的最晚 Unix 秒期限
    pub async fn drain_until(&self, owner: &str, path: &str) -> Option<i64> {
        self.routes
            .lock()
            .await
            .get(owner)?
            .get(path)?
            .drain_until(Instant::now())
    }

    pub async fn draining_paths(&self, owner: &str) -> HashSet<String> {
        let now = Instant::now();
        self.routes
            .lock()
            .await
            .get(owner)
            .into_iter()
            .flatten()
            .filter(|(_, route)| route.drain_until(now).is_some())
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// 删除映射时先撤销全部代次，再释放同路径的统计。
    pub async fn forget_route(&self, owner: &str, path: &str) {
        let mut routes = self.routes.lock().await;
        if let Some(by_path) = routes.get_mut(owner) {
            if let Some(mut route) = by_path.remove(path) {
                route.stop();
            }
            if by_path.is_empty() {
                routes.remove(owner);
            }
        }
    }
}
