//! 把映射输入校验结果转换为可以直接操作的页面提示。

use crate::ApiError;
use axum::http::StatusCode;
use tunnel_storage::Mapping;

pub(super) fn validate(row: &Mapping) -> Result<(), ApiError> {
    if row.label.trim().is_empty() {
        return Err(invalid("请填写名称"));
    }
    if row.label.len() > 120 {
        return Err(invalid("名称太长，请缩短后再保存"));
    }
    if row.note.len() > 360 || row.note.chars().any(char::is_control) {
        return Err(invalid("备注最多 360 字符，且不能包含控制字符"));
    }
    if tunnel_protocol::validate_path(&row.path).is_err() {
        return Err(invalid(
            "映射标识应以 / 开头，每一段只能用英文字母、数字、短横线或下划线，请检查后再保存",
        ));
    }
    if row.provider.is_empty() {
        return Err(invalid("请选择目标客户端"));
    }
    if tunnel_protocol::validate_target_endpoint(&row.target).is_err() {
        return Err(invalid("目的地址或端口格式不正确，请检查后再保存"));
    }
    if row.kind == "xtcp" && row.target.parse::<std::net::SocketAddr>().is_err() {
        return Err(invalid("优先直连的目的地址须填写 IP 地址"));
    }
    tunnel_storage::validate_mapping(row).map_err(|error| {
        tracing::debug!(%error, "映射输入未通过校验");
        invalid("入口协议、目标协议或转发设置不匹配，请检查后再保存")
    })
}

fn invalid(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
}
