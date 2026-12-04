//! 管理端口通过 TCP 和 QUIC 运行同一套 Axum 路由。

use anyhow::{Context, Result};
use axum::{Extension, Router, body::Body, extract::ConnectInfo};
use std::net::SocketAddr;
use tokio::{net::TcpListener, sync::watch};
use tower::ServiceExt;
use tunnel_gateway::{AdminHttp3, Http3RequestBody, Tls};
use tunnel_management::AdminCookiePolicy;

#[cfg(unix)]
mod proxy_socket;

#[derive(Clone, Copy)]
pub(in crate::run) struct DirectAdminHttp3;

pub(in crate::run) struct ManagementListeners {
    tcp: TcpListener,
    http3: AdminHttp3,
    #[cfg(unix)]
    proxy: Option<proxy_socket::Listener>,
}

impl ManagementListeners {
    pub(in crate::run) async fn bind(
        address: SocketAddr,
        certificate: watch::Receiver<Tls>,
    ) -> Result<Self> {
        let tcp = TcpListener::bind(address)
            .await
            .context("绑定管理 TCP 入口")?;
        let http3 = AdminHttp3::bind(tcp.local_addr()?, certificate)?;
        #[cfg(unix)]
        let proxy = proxy_socket::Listener::bind_if_provisioned().await?;
        Ok(Self {
            tcp,
            http3,
            #[cfg(unix)]
            proxy,
        })
    }

    pub(in crate::run) fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.tcp.local_addr()?)
    }

    pub(in crate::run) async fn run(self, router: Router) -> Result<()> {
        let direct = router
            .clone()
            .layer(Extension(AdminCookiePolicy::new(true)));
        #[cfg(unix)]
        let proxy = {
            let router = router.clone();
            async move {
                match self.proxy {
                    Some(listener) => listener.run(router).await,
                    None => std::future::pending().await,
                }
            }
        };
        let tcp = async {
            axum::serve(
                self.tcp,
                router
                    .layer(Extension(AdminCookiePolicy::new(false)))
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .context("运行管理 TCP 入口")
        };
        let http3 = self.http3.run(
            move |mut request: axum::http::Request<Http3RequestBody>, peer| {
                // HTTP/3 在本进程终止，客户端不能声明反代提供的来源或协议。
                request.headers_mut().remove("x-real-ip");
                request.headers_mut().remove("x-forwarded-for");
                request.headers_mut().remove("x-forwarded-proto");
                request.extensions_mut().insert(ConnectInfo(peer));
                request.extensions_mut().insert(DirectAdminHttp3);
                let direct = direct.clone();
                async move {
                    match direct.oneshot(request.map(Body::new)).await {
                        Ok(response) => response,
                        Err(never) => match never {},
                    }
                }
            },
        );
        #[cfg(unix)]
        tokio::try_join!(tcp, http3, proxy)?;
        #[cfg(not(unix))]
        tokio::try_join!(tcp, http3)?;
        Ok(())
    }
}
