//! 输出入口已发布或释放后，才能记录平台的应用结果。

use tunnel_session::State;

pub(super) async fn finish(
    state: &State,
    owner: &str,
    path: &str,
    revision: Option<i64>,
    applied: bool,
) {
    if let Err(error) = state
        .db
        .finish_native_mapping_receipt(owner, path, revision, applied)
        .await
    {
        tracing::warn!(%owner, %path, %error, "保存原生映射运行回执失败");
    }
}
