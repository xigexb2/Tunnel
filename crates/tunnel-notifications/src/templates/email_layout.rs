//! 邮件外壳采用流式表格和关键内联样式，正文仍经过模板渲染器验证。

/// 包含 HTML 外壳和渲染正文的 UTF-8 字节上限
pub const MAX_RENDERED_BYTES: usize = 12_288;

/// 组合已验证的正文片段与按阶段选择的显示样式
pub(super) fn render(body: &str, phase: &str, severity: &str) -> String {
    let (status, accent, badge) = match (phase, severity) {
        ("recovery", _) => ("已恢复", "#08765b", "#e0f5ea"),
        ("test", _) => ("渠道测试", "#2758a5", "#e9f1ff"),
        (_, "critical") => ("严重告警", "#a3233c", "#ffebef"),
        (_, "info") => ("运行通知", "#2758a5", "#e9f1ff"),
        _ => ("运行告警", "#8a470e", "#fff0db"),
    };
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<style>
  .notice-copy h2 {{ margin:0 0 14px;font-size:25px;line-height:1.35;color:#142637; }}
  .notice-copy h3 {{ margin:18px 0 6px;font-size:13px;color:#485c70; }}
  .notice-copy p {{ margin:0 0 12px; }}
  .notice-copy table {{ width:100%;border-collapse:collapse;margin:16px 0 20px;table-layout:fixed; }}
  .notice-copy th,.notice-copy td {{ padding:9px 10px;border-bottom:1px solid #e2eaf1;text-align:left;vertical-align:top; }}
  .notice-copy th {{ width:74px;color:#485c70;font-size:13px; }}
  .notice-copy blockquote {{ margin:16px 0 0;padding:12px 14px;border-left:3px solid {accent};background:#f1f6fa; }}
  .notice-copy pre {{ white-space:pre-wrap;overflow-wrap:anywhere; }}
  @media only screen and (max-width:420px) {{ .notice-copy,.notice-top {{ padding:16px !important; }} }}
  @media (prefers-color-scheme:dark) {{
    .notice-background {{ background:#111b27 !important; }}
    .notice-top,.notice-copy {{ background:#182533 !important;color:#e5edf6 !important;border-color:#334459 !important; }}
    .notice-copy h2,.notice-copy h3,.notice-copy th {{ color:#e5edf6 !important; }}
    .notice-copy th,.notice-copy td {{ border-color:#334459 !important; }}
    .notice-copy blockquote {{ background:#233349 !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;background:#edf3f7;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="notice-background" style="background:#edf3f7;">
<tr><td align="center" style="padding:20px 12px;">
<!--[if mso]><table role="presentation" width="600" cellpadding="0" cellspacing="0"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;font-family:Arial,'Microsoft YaHei',sans-serif;">
<tr><td class="notice-top" style="padding:18px 24px;background:#ffffff;border-top:4px solid {accent};border-bottom:1px solid #e2eaf1;border-radius:10px 10px 0 0;color:#142637;">
<strong style="font-size:16px;">Xigexb Tunnel</strong>
&nbsp;&nbsp;<span style="display:inline-block;padding:3px 9px;border-radius:4px;background:{badge};color:{accent};font-size:12px;font-weight:bold;">{status}</span>
</td></tr>
<tr><td class="notice-copy" style="padding:24px;background:#ffffff;border-radius:0 0 10px 10px;color:#22364a;font-size:15px;line-height:1.65;overflow-wrap:anywhere;word-wrap:break-word;">
{body}
</td></tr></table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table>
</body></html>"#
    )
}
