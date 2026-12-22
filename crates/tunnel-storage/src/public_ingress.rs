//! 域名授权和公共业务路由的持久化入口

pub(crate) mod acme;
pub(crate) mod certificate_resources;
mod certificates;
mod config;
mod domains;
mod history;
pub(crate) mod ingresses;
mod origin;
mod routes;
mod settings;
mod tls_routes;
pub(crate) mod web_ports;
mod web_proxy;

pub(super) use certificates::CERTIFICATE_SCHEMA;
pub use certificates::{DomainCertificate, DomainCertificateMaterial};
pub use config::{
    MAX_PUBLIC_BACKENDS, PublicBackend, PublicHealthCheck, PublicHealthKind, PublicKind,
    PublicRoute, PublicRouteConfig, PublicSocketProtocol, PublicSocketTarget,
};
pub use domains::{PublicDomain, normalize_public_domain, normalize_public_host};
pub use history::PublicRouteChange;
pub use ingresses::RouteIngress;
pub use origin::WebOrigin;
pub(crate) use routes::route_key;
pub(crate) use settings::{decode as decode_route_settings, encode as encode_route_settings};
pub use tls_routes::public_host_candidates;
pub use web_ports::{PublicListenerPort, PublicRouteConflict};
pub use web_proxy::{WebProxyError, WebProxyOptions, WebProxyRedirect};

pub(super) const PUBLIC_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public_domains (
    host VARCHAR(253) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    UNIQUE(host,owner), FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS public_routes (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, host VARCHAR(253) NOT NULL,
    kind VARCHAR(8) NOT NULL, provider VARCHAR(36), target VARCHAR(80) NOT NULL,
    enabled BIGINT NOT NULL, revision BIGINT NOT NULL, route_key VARCHAR(64) NOT NULL,
    password_hash VARCHAR(256) NOT NULL, settings TEXT NOT NULL,
    UNIQUE(host,owner,kind,route_key),
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner), FOREIGN KEY(provider) REFERENCES clients(id)
);
"#;
