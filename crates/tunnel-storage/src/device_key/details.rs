//! 客户端资料的新建、局部更新和统一输入校验。

/// 新建时，名称、备注和安全组开关必须在分配凭据前确定。
pub struct ClientDetails<'a> {
    pub(super) label: &'a str,
    pub(super) note: &'a str,
    pub(super) apply_global_security_group: bool,
}

impl<'a> ClientDetails<'a> {
    pub fn new(
        label: &'a str,
        note: &'a str,
        apply_global_security_group: bool,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            label: validate_label(label)?,
            note: validate_note(note)?,
            apply_global_security_group,
        })
    }

    pub(super) fn from_label(label: &'a str) -> anyhow::Result<Self> {
        Self::new(label, "", true).map_err(anyhow::Error::msg)
    }
}

/// 局部修改只携带本次操作的字段，避免用旧页面中的资料覆盖其他更新。
pub struct ClientPatch<'a> {
    pub(super) label: Option<&'a str>,
    pub(super) note: Option<&'a str>,
    pub(super) apply_global_security_group: Option<bool>,
}

impl<'a> ClientPatch<'a> {
    pub fn new(
        label: Option<&'a str>,
        note: Option<&'a str>,
        apply_global_security_group: Option<bool>,
    ) -> Result<Self, &'static str> {
        if label.is_none() && note.is_none() && apply_global_security_group.is_none() {
            return Err("请至少提交一个要修改的客户端字段");
        }
        Ok(Self {
            label: label.map(validate_label).transpose()?,
            note: note.map(validate_note).transpose()?,
            apply_global_security_group,
        })
    }
}

/// 仅当开关实际变化时才需要撤销运行中路由的旧策略。
pub enum ClientUpdate {
    Missing,
    Saved,
    SecurityChanged,
}

fn validate_label(label: &str) -> Result<&str, &'static str> {
    let label = label.trim();
    if label.is_empty() || label.len() > 120 || label.chars().any(char::is_control) {
        return Err("客户端名称不能为空，最多 120 字节，且不能包含控制字符");
    }
    Ok(label)
}

fn validate_note(note: &str) -> Result<&str, &'static str> {
    let note = note.trim();
    if note.len() > 360 || note.chars().any(char::is_control) {
        return Err("客户端备注最多 360 字节，且不能包含控制字符");
    }
    Ok(note)
}
