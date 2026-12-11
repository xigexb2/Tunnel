//! TCP 提供 Web 管理，QUIC 提供设备领证。

use anyhow::{Context, Result};
use axum::{Extension, Router, body::Body, extract::ConnectInfo};
use std::net::SocketAddr;
use tokio::{net::TcpListener, sync::watch};
use tower::ServiceExt;
use tunnel_gateway::{AdminHttp3, Http3RequestBody, Tls};
use tunnel_management::AdminCookiePolicy;

#[cfg(unix)]
mod proxy_socket;

/// 标识直接由设备领证 HTTP/3 监听接收的请求
#[derive(Clone, Copy)]
pub(in crate::run) struct DirectAdminHttp3;

/// 同代次管理 Web TCP 与设备签发 QUIC 监听
pub(in crate::run) struct ManagementListeners {
    tcp: TcpListener,
    http3: AdminHttp3,
    #[cfg(unix)]
    proxy: Option<proxy_socket::Listener>,
}

use tokio_util::sync::CancellationToken;

impl ManagementListeners {
    /// 按配置同时准备浏览器入口与原生设备签发入口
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

    /// 取得管理 Web TCP 套接字实际绑定地址
    pub(in crate::run) fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.tcp.local_addr()?)
    }

    /// 将各监听交给对应路由，任一入口返回错误时取消其余入口
    pub(in crate::run) async fn run(
        self,
        router: Router,
        enrollment: Router,
        shutdown: CancellationToken,
    ) -> Result<()> {
        #[cfg(unix)]
        let proxy = {
            let router = router.clone();
            let shutdown = shutdown.clone();
            async move {
                match self.proxy {
                    Some(listener) => listener.run(router, shutdown).await,
                    None => {
                        shutdown.cancelled().await;
                        Ok(())
                    }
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
            .with_graceful_shutdown(shutdown.clone().cancelled_owned())
            .await
            .context("运行管理 TCP 入口")
        };
        let serve_http3 = self.http3.run(
            move |mut request: axum::http::Request<Http3RequestBody>, peer| {
                // HTTP/3 在本进程终止，客户端不能声明反代提供的来源或协议。
                request.headers_mut().remove("x-real-ip");
                request.headers_mut().remove("x-forwarded-for");
                request.headers_mut().remove("x-forwarded-proto");
                request.extensions_mut().insert(ConnectInfo(peer));
                request.extensions_mut().insert(DirectAdminHttp3);
                let enrollment = enrollment.clone();
                async move {
                    match enrollment.oneshot(request.map(Body::new)).await {
                        Ok(response) => response,
                        Err(never) => match never {},
                    }
                }
            },
        );
        let http3 = async {
            tokio::select! {
                _ = shutdown.cancelled() => Ok(()),
                result = serve_http3 => result,
            }
        };
        #[cfg(unix)]
        tokio::try_join!(tcp, http3, proxy)?;
        #[cfg(not(unix))]
        tokio::try_join!(tcp, http3)?;
        Ok(())
    }
}
