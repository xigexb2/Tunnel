//! Route 53 XML 响应的受控解析和转义。

pub(super) fn tag_values(body: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut remaining = body;
    while let Some(start) = remaining.find(&open) {
        let value_start = start + open.len();
        let Some(end) = remaining[value_start..].find(&close) else {
            break;
        };
        values.push(remaining[value_start..value_start + end].to_owned());
        remaining = &remaining[value_start + end + close.len()..];
    }
    values
}

pub(super) fn matching_record_set<'a>(body: &'a str, expected_name: &str) -> Option<&'a str> {
    let open = "<ResourceRecordSet>";
    let close = "</ResourceRecordSet>";
    let mut remaining = body;
    while let Some(start) = remaining.find(open) {
        let value_start = start + open.len();
        let end = remaining[value_start..].find(close)?;
        let record = &remaining[value_start..value_start + end];
        let name = tag_values(record, "Name").into_iter().next()?;
        let record_type = tag_values(record, "Type").into_iter().next()?;
        if name.eq_ignore_ascii_case(expected_name) && record_type == "TXT" {
            return Some(record);
        }
        remaining = &remaining[value_start + end + close.len()..];
    }
    None
}

pub(super) fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(super) fn xml_unescape(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub(super) fn unquote(value: &str) -> String {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
        .to_owned()
}
