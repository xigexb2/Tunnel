//! 从同一份文件清单生成预览、单个附件和部署压缩包。
//!
//! author: xigexb
//! data: 2026-12-12T13:40:46+08:00
//! since: 0.0.2

use super::{Artifact, Draft};
use crate::{ApiError, account_access::encode_entries, failure};
use axum::{
    Json,
    body::Bytes,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Default)]
struct SecretBytes(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// 清单只登记服务端编写的相对路径；按需生成的文件在预览时没有正文。
pub(super) struct Files {
    config_name: &'static str,
    config: Zeroizing<String>,
    entries: Vec<(&'static str, Option<SecretBytes>)>,
}

impl Files {
    pub(super) fn new(config_name: &'static str, config: String) -> Self {
        Self {
            config_name,
            config: Zeroizing::new(config),
            entries: Vec::new(),
        }
    }

    pub(super) fn register(&mut self, name: &'static str, contents: Option<Vec<u8>>) {
        self.entries.push((
            name,
            contents.map(|bytes| SecretBytes(Zeroizing::new(bytes))),
        ));
    }

    pub(super) fn respond(
        mut self,
        input: &Draft,
        id: Uuid,
        host: &str,
        port: u16,
    ) -> Result<Response, ApiError> {
        let mut response = match input.artifact {
            Artifact::Preview => {
                let names = std::iter::once(self.config_name)
                    .chain(self.entries.iter().map(|e| e.0))
                    .collect::<Vec<_>>();
                Json(json!({"filename":self.config_name,"config":self.config.as_str(),"files":names,"host":host,"port":port})).into_response()
            }
            Artifact::File => {
                let name = input.file.as_deref().unwrap_or_default();
                if name == self.config_name {
                    attachment(
                        name,
                        Bytes::from_owner(SecretBytes(Zeroizing::new(
                            std::mem::take(&mut *self.config).into_bytes(),
                        ))),
                    )?
                } else {
                    let (_, body) = self
                        .entries
                        .into_iter()
                        .find(|(entry, _)| *entry == name)
                        .ok_or(ApiError(StatusCode::NOT_FOUND, "当前配置不包含此文件"))?;
                    attachment(name, Bytes::from_owner(body.ok_or_else(missing)?))?
                }
            }
            Artifact::Bundle => {
                let mut entries = vec![(self.config_name, self.config.as_bytes())];
                for (name, body) in &self.entries {
                    entries.push((*name, body.as_ref().ok_or_else(missing)?.as_ref()));
                }
                attachment(
                    &format!("client-{id}.zip"),
                    encode_entries(entries.into_iter()).map_err(failure)?,
                )?
            }
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }
}

fn missing() -> ApiError {
    ApiError(StatusCode::CONFLICT, "部署材料尚未准备完成")
}

fn attachment(name: &str, body: Bytes) -> Result<Response, ApiError> {
    let basename = name.rsplit('/').next().unwrap_or(name);
    let mime = if basename.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    };
    let mut response = ([(header::CONTENT_TYPE, mime)], body).into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{basename}\"")).map_err(failure)?,
    );
    Ok(response)
}
