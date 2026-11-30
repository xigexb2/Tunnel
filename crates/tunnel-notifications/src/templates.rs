//! 通知与邮件使用各自独立的模板，仅渲染投递摘要字段。

use crate::Notice;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{env, fs::File, io::Read};
use tunnel_storage::notifications::NotificationMessage;

const FILE_LIMIT: u64 = 16 * 1024;

/// 投递和预览共用启动时加载的模板快照。
pub struct NotificationTemplates {
    notification: Template,
    email: Template,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    title: String,
    body: String,
}

impl NotificationTemplates {
    pub(super) fn load() -> Result<Self> {
        Ok(Self {
            notification: Template::load(
                "XIGEXB_NOTIFICATION_TEMPLATE_FILE",
                include_str!("../templates/notification.json"),
            )?,
            email: Template::load(
                "XIGEXB_EMAIL_TEMPLATE_FILE",
                include_str!("../templates/email.json"),
            )?,
        })
    }

    /// 使用示例消息预览模板，渲染过程只读取摘要。
    pub fn preview(&self, kind: &str, message: &NotificationMessage) -> Result<(String, String)> {
        self.render(
            kind,
            &Notice {
                id: "preview-delivery",
                title: &message.title,
                body: &message.body,
                resource: &message.resource,
                event_type: &message.event_type,
                severity: &message.severity,
            },
        )
    }

    pub(super) fn render(&self, kind: &str, notice: &Notice<'_>) -> Result<(String, String)> {
        let template = if crate::is_email(kind) {
            &self.email
        } else {
            &self.notification
        };
        let title = render(&template.title, notice, 192)?;
        let body = render(&template.body, notice, 8192)?;
        ensure!(!title.trim().is_empty(), "通知标题为空");
        Ok((title, body))
    }
}

impl Template {
    fn load(variable: &str, built_in: &str) -> Result<Self> {
        let value = match env::var_os(variable) {
            Some(path) => {
                let mut input = String::new();
                File::open(path)
                    .with_context(|| format!("无法打开 {variable}"))?
                    .take(FILE_LIMIT + 1)
                    .read_to_string(&mut input)
                    .with_context(|| format!("无法读取 {variable}"))?;
                ensure!(input.len() as u64 <= FILE_LIMIT, "通知模板文件过大");
                serde_json::from_str(&input)
            }
            None => serde_json::from_str(built_in),
        };
        let template: Self = value.map_err(|_| anyhow::anyhow!("{variable} 模板格式无效"))?;
        ensure!(
            !template.title.trim().is_empty() && !template.title.chars().any(char::is_control),
            "通知模板标题无效"
        );
        let empty = Notice {
            id: "",
            title: "",
            body: "",
            resource: "",
            event_type: "",
            severity: "",
        };
        render(&template.title, &empty, 192)?;
        render(&template.body, &empty, 8192)?;
        Ok(template)
    }
}

fn render(template: &str, notice: &Notice<'_>, limit: usize) -> Result<String> {
    let mut output = String::new();
    let mut rest = template;
    while let Some((literal, field)) = rest.split_once("{{") {
        let Some((name, remaining)) = field.split_once("}}") else {
            bail!("通知模板变量缺少结束符");
        };
        let value = match name {
            "title" => notice.title,
            "body" => notice.body,
            "resource" => notice.resource,
            "event_type" => notice.event_type,
            "severity" => notice.severity,
            "delivery_id" => notice.id,
            _ => bail!("通知模板含未知变量"),
        };
        ensure!(
            output.len() + literal.len() + value.len() <= limit,
            "通知渲染结果过长"
        );
        output.push_str(literal);
        output.push_str(value);
        rest = remaining;
    }
    ensure!(output.len() + rest.len() <= limit, "通知渲染结果过长");
    output.push_str(rest);
    Ok(output)
}
