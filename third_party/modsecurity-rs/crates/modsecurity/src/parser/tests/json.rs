//! A configuration written in JSON builds what it builds in SecLang.
//!
//! Every directive of the real configurations (OWASP CRS when `CRS_DIR` is
//! set, the rules of the regression tests, ...) is written in JSON from
//! its syntax tree, and loaded in the place of the directive: the
//! configuration builds the same rules and the same properties.
//!
//! With `JSON_SEEDS` set to a directory, the documents are written there:
//! the seeds of the `json_config` fuzz target (`fuzz/README.md`).

use serde_json::{Map, Value, json};

use super::{Outcome, dump, real_configs, without_addresses};
use crate::parser::build::{operator_spec, unescape_quotes};
use crate::parser::driver::Driver;
use crate::parser::syntax::{
    self, Action, ActionKind, Directive, Modifier, Piece, Selector, SetVarOp, SettingValue, Statement, Target, Text,
    UpdateBy, VarRef,
};

/// A piece of a configuration: directives written in JSON, or the ones
/// that JSON cannot hold, as they are.
enum Segment {
    Json(Vec<Value>),
    SecLang(Vec<u8>),
}

/// The text of `t`, which JSON holds when it is UTF-8.
fn utf8(t: Text<'_>) -> Option<String> {
    String::from_utf8(t.bytes().into_owned()).ok()
}

fn variable(v: &VarRef<'_>, modifier: Option<Modifier>) -> Option<Value> {
    let mut o = Map::new();
    o.insert("name".into(), v.name.into());
    match v.selector {
        Selector::None => {}
        Selector::Key(key) => drop(o.insert("key".into(), utf8(key)?.into())),
        Selector::Regex(regex) => drop(o.insert("regex".into(), utf8(regex)?.into())),
    }
    match modifier {
        Some(Modifier::Exclusion) => drop(o.insert("exclude".into(), true.into())),
        Some(Modifier::Count) => drop(o.insert("count".into(), true.into())),
        None => {}
    }
    Some(Value::Object(o))
}

/// The pieces of a string with macros, each text as `read` reads it: a
/// string when they are one text, a list otherwise.
fn text(pieces: &[Piece<'_>], read: fn(&[u8]) -> Vec<u8>) -> Option<Value> {
    let mut parts = Vec::new();
    for piece in pieces {
        parts.push(match piece {
            Piece::Text(t) => Value::String(String::from_utf8(read(&t.bytes())).ok()?),
            Piece::Macro { var, .. } => variable(var, None)?,
        });
    }
    Some(match parts.as_slice() {
        [text @ Value::String(_)] => text.clone(),
        _ => Value::Array(parts),
    })
}

/// A plain value: a number when it is written as one.
fn plain(v: &str) -> Value {
    match v.parse::<u64>() {
        Ok(number) if number.to_string() == v => number.into(),
        _ => v.into(),
    }
}

fn targets(list: &[Target<'_>]) -> Option<Value> {
    Some(list.iter().map(|t| variable(&t.var, t.modifier)).collect::<Option<Vec<_>>>()?.into())
}

fn as_written(text: &[u8]) -> Vec<u8> {
    text.to_vec()
}

fn operator(o: &syntax::Operator<'_>) -> Option<Value> {
    let name = o.name.unwrap_or("rx");
    let spec = operator_spec(name, false, true).ok()?;
    let mut json = Map::new();
    json.insert("name".into(), name.into());
    if spec.takes_param {
        let read = if o.quoted && !spec.regex_param { unescape_quotes } else { as_written };
        json.insert("value".into(), text(&o.param, read)?);
    }
    if o.negated {
        json.insert("negated".into(), true.into());
    }
    Some(Value::Object(json))
}

fn is_chain(a: &Action<'_>) -> bool {
    matches!(&a.kind, ActionKind::Plain { name, text } if name.eq_ignore_ascii_case("chain") && !text.bytes().contains(&b':'))
}

/// The action in JSON. The value of a plain action is what follows its
/// `:`, without the quotes around it, and a number when it is one.
fn action(a: &Action<'_>) -> Option<Value> {
    Some(match &a.kind {
        ActionKind::Plain { name, text } => {
            let text = utf8(*text)?;
            match text.split_once(':') {
                None => json!({"name": name}),
                Some((_, v)) => {
                    let v = v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or(v);
                    json!({"name": name, "value": plain(v)})
                }
            }
        }
        ActionKind::Macro { name, value } => json!({"name": name, "value": text(value, as_written)?}),
        ActionKind::InitCol { collection, value } => {
            json!({"name": "initcol", "collection": collection, "value": text(value, as_written)?})
        }
        ActionKind::SetVar { unset, collection, key, op } => {
            let mut json = Map::new();
            json.insert("name".into(), "setvar".into());
            json.insert("collection".into(), (*collection).into());
            json.insert("key".into(), text(key, as_written)?);
            match op {
                _ if *unset => drop(json.insert("op".into(), "unset".into())),
                None => {}
                Some((op, value)) => {
                    match op {
                        SetVarOp::Set => {}
                        SetVarOp::Add => drop(json.insert("op".into(), "add".into())),
                        SetVarOp::Subtract => drop(json.insert("op".into(), "subtract".into())),
                    }
                    json.insert("value".into(), text(value, as_written)?);
                }
            }
            Value::Object(json)
        }
    })
}

/// The actions of a directive without `chain`, and whether it has it.
fn actions(list: &[Action<'_>]) -> Option<(Value, bool)> {
    let rest = list.iter().filter(|a| !is_chain(a)).map(action).collect::<Option<Vec<_>>>()?;
    Some((rest.into(), list.iter().any(is_chain)))
}

/// The actions of a directive that is not a rule: it has no `chain`.
fn actions_alone(list: &[Action<'_>]) -> Option<Value> {
    actions(list).filter(|(_, chain)| !chain).map(|(list, _)| list)
}

/// A `SecRule` in JSON without its `directive`, and whether it has
/// `chain`.
fn rule(directive: &Directive<'_>) -> Option<(Map<String, Value>, bool)> {
    let Directive::Rule { variables, operator: op, actions: list } = directive else { return None };
    let mut json = Map::new();
    json.insert("variables".into(), targets(variables)?);
    json.insert("operator".into(), operator(op)?);
    let (list, chain) = actions(list.as_deref().unwrap_or_default())?;
    json.insert("actions".into(), list);
    Some((json, chain))
}

/// The directive that starts with the first of `statements` in JSON, and
/// how many statements it is: a rule with a chain is the statements of
/// its chain.
fn directive(statements: &[Statement<'_>]) -> Option<(Value, usize)> {
    let one = |json: Value| Some((json, 1));
    match &statements.first()?.directive {
        Directive::Rule { .. } => {
            // The rules of the chain, the first one last.
            let mut rules = Vec::new();
            let mut chains = true;
            while chains {
                let (json, more) = rule(&statements.get(rules.len())?.directive)?;
                rules.insert(0, json);
                chains = more;
            }
            let used = rules.len();
            let mut whole: Option<Map<String, Value>> = None;
            for mut json in rules {
                if let Some(next) = whole {
                    json.insert("chain".into(), next.into());
                }
                whole = Some(json);
            }
            let mut whole = whole?;
            whole.insert("directive".into(), "SecRule".into());
            Some((whole.into(), used))
        }
        Directive::Action(list) => one(json!({"directive": "SecAction", "actions": actions_alone(list)?})),
        Directive::DefaultAction(list) => {
            one(json!({"directive": "SecDefaultAction", "actions": actions_alone(list)?}))
        }
        Directive::Script { path, actions: list } => one(json!({
            "directive": "SecRuleScript",
            "value": utf8(path.text)?,
            "actions": actions_alone(list.as_deref()?)?,
        })),
        Directive::UpdateTarget { by, selector, variables } => {
            let name = match by {
                UpdateBy::Id => "SecRuleUpdateTargetById",
                UpdateBy::Tag => "SecRuleUpdateTargetByTag",
                UpdateBy::Msg => "SecRuleUpdateTargetByMsg",
            };
            one(json!({"directive": name, "value": plain(&utf8(selector.text)?), "variables": targets(variables)?}))
        }
        Directive::UpdateAction { id, actions: list } => one(json!({
            "directive": "SecRuleUpdateActionById",
            "value": plain(&utf8(id.text)?),
            "actions": actions_alone(list)?,
        })),
        Directive::Setting { keyword, value, .. } => match value.as_ref().ok()? {
            // The directive without a value.
            SettingValue::Word("") => one(json!({"directive": keyword})),
            SettingValue::Word(word) => one(json!({"directive": keyword, "value": word})),
            // (The one form that means something: text after the
            // separator of `SecArgumentSeparator` is ignored.)
            SettingValue::Text { form: 2, .. } if keyword.eq_ignore_ascii_case("SecArgumentSeparator") => None,
            SettingValue::Text { text, .. } => one(json!({"directive": keyword, "value": plain(&utf8(*text)?)})),
        },
    }
}

/// Whether the directive is a rule with the `chain` action.
fn starts_chain(directive: &Directive<'_>) -> Option<bool> {
    match directive {
        Directive::Rule { actions, .. } | Directive::Script { actions, .. } => {
            Some(actions.as_deref().unwrap_or_default().iter().any(is_chain))
        }
        _ => None,
    }
}

/// `data` in pieces, with the directives that JSON can hold in JSON;
/// `None` when it has a syntax error.
fn segments(data: &[u8]) -> Option<Vec<Segment>> {
    let source = syntax::Source::new(data);
    let statements = syntax::statements(&source).collect::<Result<Vec<_>, _>>().ok()?;
    let mut out: Vec<Segment> = Vec::new();
    // The statement continues a chain that stays in SecLang.
    let mut in_chain = false;
    let mut i = 0;
    while i < statements.len() {
        let statement = &statements[i];
        // A rule in JSON starts a chain of its own.
        let is_rule = matches!(statement.directive, Directive::Rule { .. } | Directive::Script { .. });
        match directive(&statements[i..]).filter(|_| !(in_chain && is_rule)) {
            Some((json, used)) => {
                match out.last_mut() {
                    Some(Segment::Json(directives)) => directives.push(json),
                    _ => out.push(Segment::Json(vec![json])),
                }
                i += used;
            }
            None => {
                let text = &data[statement.span.start..statement.span.end];
                match out.last_mut() {
                    Some(Segment::SecLang(piece)) => piece.extend_from_slice(text),
                    _ => out.push(Segment::SecLang(text.to_vec())),
                }
                if let Some(Segment::SecLang(piece)) = out.last_mut() {
                    piece.push(b'\n');
                }
                in_chain = starts_chain(&statement.directive).unwrap_or(in_chain);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The document of `directives`.
fn document(directives: &[Value]) -> String {
    json!({"directives": directives}).to_string()
}

/// What the pieces build, loaded one after the other.
fn load(segments: &[Segment], reference: &str) -> Outcome {
    let mut d = Driver::new();
    for segment in segments {
        let loaded = match segment {
            Segment::Json(directives) => d.parse_json(document(directives).as_bytes(), reference),
            Segment::SecLang(text) => d.parse_bytes(text, reference),
        };
        if let Err(failed) = loaded {
            return Outcome::Rejected(failed.0);
        }
    }
    Outcome::Accepted(without_addresses(&dump(&d)))
}

/// A dump without the lines of the rules: a rule in JSON is not on the
/// line its directive is on.
fn without_lines(outcome: Outcome) -> Outcome {
    match outcome {
        Outcome::Accepted(dump) => Outcome::Accepted(
            dump.lines().filter(|line| !line.trim_start().starts_with("line_number:")).collect::<Vec<_>>().join("\n"),
        ),
        rejected => rejected,
    }
}

#[test]
fn json_builds_what_seclang_builds() {
    let seeds = std::env::var_os("JSON_SEEDS").map(std::path::PathBuf::from);
    let (mut in_json, mut in_seclang, mut compared) = (0, 0, 0);
    let mut failures = Vec::new();
    for c in &real_configs() {
        let Some(segments) = segments(&c.data) else { continue };
        // As one piece of SecLang, and with its directives in JSON.
        let seclang = without_lines(load(&[Segment::SecLang(c.data.clone())], &c.reference));
        if matches!(seclang, Outcome::Rejected(_)) {
            continue;
        }
        let json = without_lines(load(&segments, &c.reference));
        if seclang != json {
            failures.push(format!("{}: {}", c.name, super::describe(&seclang, &json)));
        }
        compared += 1;
        for (i, segment) in segments.iter().enumerate() {
            match segment {
                Segment::Json(directives) => {
                    in_json += directives.len();
                    if let Some(dir) = &seeds {
                        let seed = dir.join(format!("{compared}-{i}.json"));
                        std::fs::write(seed, document(directives)).expect("a seed written");
                    }
                }
                Segment::SecLang(_) => in_seclang += 1,
            }
        }
    }
    assert!(failures.is_empty(), "{} of {compared} differ:\n{}", failures.len(), failures.join("\n\n"));
    println!("{in_json} directives in JSON, {in_seclang} pieces left in SecLang, in {compared} configurations");
    // The regression tests alone have more than three thousand directives.
    assert!(in_json > 3000, "{in_json} directives in JSON");
    // A piece left in SecLang is a chain that is not closed, or text that
    // is not UTF-8.
    assert!(in_seclang < 60, "{in_seclang} pieces left in SecLang");
}
