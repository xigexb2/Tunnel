//! Configurations written in JSON, for the programs that write them
//! (`docs/json-configuration.md`).
//!
//! The document is a list of directives, each with the parts its SecLang
//! directive has, by the names SecLang gives them: a `SecRule` has its
//! variables, its operator and its actions, a setting has its value. What
//! differs is how a text is written: a JSON string is the text itself.
//! Nothing in it is read as a quote, an escape or a macro, so every text
//! can be written, and JSON's own escaping is done by the library that
//! writes the file. A macro is a variable of its own, in a list with the
//! texts around it.
//!
//! ```json
//! {"directives": [
//!     {"directive": "SecRuleEngine", "value": "On"},
//!     {"directive": "SecRule",
//!      "variables": [{"name": "RESPONSE_BODY"}],
//!      "operator": {"name": "contains", "value": "this is a \"quote\""},
//!      "actions": [{"name": "id", "value": 1001}, {"name": "phase", "value": 4}, {"name": "deny"}]}
//! ]}
//! ```
//!
//! The directives are applied by what applies those of SecLang
//! (`build.rs`, `settings.rs`, `actions::seclang`), and what they build is
//! the same.

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::actions::init_col::InitCol;
use crate::actions::rule_action::RuleAction;
use crate::actions::seclang::{self, ParsedAction, other};
use crate::actions::set_var::{Destination, SetVar, SetVarOperation};
use crate::operators::operator::{self, RuleOperator};
use crate::parser::build::{Builder, operator_spec, variable};
use crate::parser::driver::{Driver, Failed, Position, Res};
use crate::parser::settings::Given;
use crate::parser::syntax::{self, UpdateBy, setting};
use crate::rule::RuleProperty;
use crate::run_time_string::RunTimeString;
use crate::variables::WrittenKey;
use crate::variables::variable::{Targets, Variable};

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/// A configuration. Each directive is read on its own, so that it knows
/// where it is in the file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    #[serde(borrow)]
    directives: Vec<&'a RawValue>,
}

/// A directive, and the rule that continues a rule (`chain`, which has no
/// `directive`). Which of the other parts a directive has is its own:
/// a `SecRule` has `variables`, an `operator`, `actions` and maybe a
/// `chain`, a setting has a `value`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    directive: Option<String>,
    value: Option<Text>,
    variables: Option<Vec<JsonVariable>>,
    operator: Option<JsonOperator>,
    actions: Option<Vec<JsonAction>>,
    chain: Option<Box<Entry>>,
}

/// A variable: `ARGS`, with `key` the argument `ARGS:key`, with `regex`
/// the arguments `ARGS:/regex/`. As a target of a rule, `exclude` is
/// `!ARGS:key` and `count` is `&ARGS`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonVariable {
    name: String,
    key: Option<String>,
    regex: Option<String>,
    #[serde(default)]
    exclude: bool,
    #[serde(default)]
    count: bool,
}

/// `@name value`, or `!@name value` when `negated`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonOperator {
    name: String,
    value: Option<Text>,
    #[serde(default)]
    negated: bool,
}

/// An action by its SecLang name, `name:value`. `setvar` is
/// `collection.key`, changed as `op` says with `value`, and `initcol` is
/// `collection=value`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonAction {
    name: String,
    value: Option<Text>,
    collection: Option<String>,
    key: Option<Text>,
    op: Option<SetVarOp>,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum SetVarOp {
    Set,
    Add,
    Subtract,
    Unset,
}

/// A text: a string, or a list of strings and of the variables whose value
/// takes their place when the rule runs (SecLang's `%{VAR}`). A whole
/// number is the text of its digits (`"value": 403`).
struct Text(Vec<Part>);

enum Part {
    Text(String),
    Variable(JsonVariable),
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl<'de> Visitor<'de> for TextVisitor {
            type Value = Text;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string, a whole number, or a list of strings and variables")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(text.to_string())]))
            }

            fn visit_u64<E: de::Error>(self, number: u64) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(number.to_string())]))
            }

            fn visit_i64<E: de::Error>(self, number: i64) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(number.to_string())]))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Text, A::Error> {
                let mut parts = Vec::new();
                while let Some(part) = list.next_element()? {
                    parts.push(part);
                }
                Ok(Text(parts))
            }
        }

        deserializer.deserialize_any(TextVisitor)
    }
}

impl<'de> Deserialize<'de> for Part {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PartVisitor;

        impl<'de> Visitor<'de> for PartVisitor {
            type Value = Part;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or a variable")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Part, E> {
                Ok(Part::Text(text.to_string()))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Part, A::Error> {
                JsonVariable::deserialize(de::value::MapAccessDeserializer::new(map)).map(Part::Variable)
            }
        }

        deserializer.deserialize_any(PartVisitor)
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// Whether the file at `path` holds a configuration in JSON: its name
/// says so.
pub(crate) fn is_json(path: &std::path::Path) -> bool {
    path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

/// Loads the JSON document `data`, read from the file `file` (an index in
/// the driver's file names): each directive is applied before the next is
/// read, and the first that is refused stops the load.
pub(crate) fn load(driver: &mut Driver, data: &[u8], file: usize) -> Res<()> {
    let fail = |driver: &Driver, line, column, message: &str| {
        Err(Failed(driver.error_at(Position { file, line, column }, message, "")))
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return fail(driver, 1, 1, "The JSON configuration is not UTF-8.");
    };
    let document: Document<'_> = match serde_json::from_str(text) {
        Ok(document) => document,
        Err(error) => return fail(driver, error.line(), error.column(), &message(&error)),
    };
    // Where the directives are in the file.
    let source = syntax::Source::new(data);
    for (index, raw) in document.directives.iter().enumerate() {
        // The directive is a piece of `text`.
        let at = raw.get().as_ptr() as usize - text.as_ptr() as usize;
        let start = source.position(at);
        let entry: Entry = match serde_json::from_str(raw.get()) {
            Ok(entry) => entry,
            Err(error) => {
                // The error is on a line of the directive, counted from 1.
                let column = if error.line() == 1 { start.column + error.column() - 1 } else { error.column() };
                return fail(driver, start.line + error.line() - 1, column, &message(&error));
            }
        };
        // The directive starts a chain of its own, whatever came before it.
        driver.end_chain();
        let within = format!("directives[{index}]: ");
        let mut b = Builder { driver, file, source: &source, line: start.line, at, within };
        match read(entry, &b.file_name()) {
            Ok(directive) => apply(&mut b, directive)?,
            Err(error) => return b.fail(&error),
        }
    }
    Ok(())
}

/// What `error` says, without where: the position it gives is in the
/// piece that was read, not in the file.
fn message(error: &serde_json::Error) -> String {
    let text = error.to_string();
    let end = text.rfind(" at line ").unwrap_or(text.len());
    format!("Invalid JSON configuration: {}.", &text[..end])
}

// ---------------------------------------------------------------------------
// The directives
// ---------------------------------------------------------------------------

/// The parts of a `SecRule`.
type RuleParts = (Vec<Variable>, RuleOperator, Vec<ParsedAction>);

/// A directive, with its parts built.
enum Directive {
    /// A `SecRule` and the rules that continue it.
    Rule(Vec<RuleParts>),
    Action(Vec<ParsedAction>),
    DefaultAction(Vec<ParsedAction>),
    Script(String, Vec<ParsedAction>),
    UpdateTargets(UpdateBy, String, Targets),
    UpdateActions(String, Vec<ParsedAction>),
    Setting(String, Given),
}

/// What reading a directive gives, or what is wrong with how it is
/// written: the message, without where.
type Built<T> = Result<T, String>;

/// `result`, with the place of its error in the directive.
fn within<T>(place: impl std::fmt::Display, result: Built<T>) -> Built<T> {
    result.map_err(|error| format!("{place}: {error}"))
}

impl Entry {
    /// Refuses the parts that the directive `name` does not have: every
    /// part but those of `has`.
    fn only(&self, name: &str, has: &[&str]) -> Built<()> {
        let given = [
            ("value", self.value.is_some()),
            ("variables", self.variables.is_some()),
            ("operator", self.operator.is_some()),
            ("actions", self.actions.is_some()),
            ("chain", self.chain.is_some()),
        ];
        match given.iter().find(|(part, given)| *given && !has.contains(part)) {
            Some((part, _)) => Err(format!("{name} has no `{part}`")),
            None => Ok(()),
        }
    }
}

/// The part `part` of the directive `name`, which needs it.
fn needed<T>(name: &str, part: &str, value: Option<T>) -> Built<T> {
    value.ok_or_else(|| format!("{name} needs `{part}`"))
}

/// Reads a directive of the file `file_name`.
fn read(mut entry: Entry, file_name: &str) -> Built<Directive> {
    let name = entry.directive.take().ok_or("a directive needs its name, `directive`")?;
    let lower = name.to_ascii_lowercase();
    Ok(match lower.as_str() {
        "secrule" => Directive::Rule(chain(entry, file_name)?),
        "secaction" | "secdefaultaction" => {
            entry.only(&name, &["actions"])?;
            let actions = actions(needed(&name, "actions", entry.actions)?, file_name)?;
            if lower == "secaction" { Directive::Action(actions) } else { Directive::DefaultAction(actions) }
        }
        "secrulescript" => {
            entry.only(&name, &["value", "actions"])?;
            let path = needed(&name, "value", plain(entry.value)?)?;
            Directive::Script(path, actions(needed(&name, "actions", entry.actions)?, file_name)?)
        }
        "secruleupdatetargetbyid" | "secruleupdatetargetbytag" | "secruleupdatetargetbymsg" => {
            entry.only(&name, &["value", "variables"])?;
            let by = match &lower["secruleupdatetargetby".len()..] {
                "id" => UpdateBy::Id,
                "tag" => UpdateBy::Tag,
                _ => UpdateBy::Msg,
            };
            let selector = needed(&name, "value", plain(entry.value)?)?;
            Directive::UpdateTargets(by, selector, targets(needed(&name, "variables", entry.variables)?)?)
        }
        "secruleupdateactionbyid" => {
            entry.only(&name, &["value", "actions"])?;
            let id = needed(&name, "value", plain(entry.value)?)?;
            Directive::UpdateActions(id, actions(needed(&name, "actions", entry.actions)?, file_name)?)
        }
        _ => {
            entry.only(&name, &["value"])?;
            let given = given(&name, plain(entry.value)?)?;
            Directive::Setting(name, given)
        }
    })
}

/// Applies a directive, as its SecLang directive is.
fn apply(b: &mut Builder<'_, '_>, directive: Directive) -> Res<()> {
    match directive {
        Directive::Rule(rules) => {
            for (variables, operator, actions) in rules {
                b.sec_rule(variables, operator, actions)?;
            }
            Ok(())
        }
        Directive::Action(actions) => b.sec_action(actions),
        Directive::DefaultAction(actions) => b.sec_default_action(actions),
        Directive::Script(path, actions) => b.sec_rule_script(&path, actions),
        Directive::UpdateTargets(by, selector, targets) => b.update_targets(by, &selector, targets),
        Directive::UpdateActions(id, actions) => {
            let rule_id = b.rule_id("SecRuleUpdateActionById", &id)?;
            b.update_actions(rule_id, actions)
        }
        Directive::Setting(name, given) => match b.apply_setting(&name, &given) {
            Some(applied) => applied,
            None => b.fail(&format!("Unknown directive: {name}")),
        },
    }
}

/// The value of the setting `name`: one of its words, or its text as it
/// is.
fn given(name: &str, value: Option<String>) -> Built<Given> {
    let form = setting::form(name).ok_or_else(|| format!("Unknown directive: {name}"))?;
    let text = match (form, value) {
        (setting::Form::Words([]), None) => String::new(),
        (setting::Form::Words([]), Some(_)) => return Err(format!("{name} has no `value`")),
        (_, None) => return Err(format!("{name} needs `value`")),
        (setting::Form::Words(words), Some(value)) => match words.iter().find(|w| w.eq_ignore_ascii_case(&value)) {
            Some(word) => word.to_string(),
            None => return Err(format!("Invalid value for {name}: {value}")),
        },
        // As SecLang refuses `""`.
        (setting::Form::Value(_), Some(value)) if value.is_empty() => {
            return Err(format!("Invalid value for {name}: \"\""));
        }
        (setting::Form::Value(_), Some(value)) => value,
    };
    Ok(Given { text })
}

/// A `SecRule` and the rules that continue it, the one `chain` of the
/// other. A rule that is continued has the `chain` action of SecLang.
fn chain(first: Entry, file_name: &str) -> Built<Vec<RuleParts>> {
    let mut rules = Vec::new();
    let mut next = Some(Box::new(first));
    while let Some(rule) = next {
        // `chain: chain: ` for the third rule.
        let place = "chain: ".repeat(rules.len());
        let name = if rules.is_empty() { "SecRule" } else { "a rule of a chain" };
        let read = || {
            if rule.directive.is_some() {
                return Err("a rule of a chain has no `directive`".to_string());
            }
            rule.only(name, &["variables", "operator", "actions", "chain"])?;
            let variables = targets(needed(name, "variables", rule.variables)?)?.of_rule();
            let operator = within("operator", operator(needed(name, "operator", rule.operator)?, file_name))?;
            let mut actions = actions(rule.actions.unwrap_or_default(), file_name)?;
            if rule.chain.is_some() {
                actions.push(ParsedAction::Property(RuleProperty::Chain));
            }
            Ok(((variables, operator, actions), rule.chain))
        };
        let (read, chain) = read().map_err(|error: String| format!("{place}{error}"))?;
        rules.push(read);
        next = chain;
    }
    Ok(rules)
}

// ---------------------------------------------------------------------------
// The parts of a directive
// ---------------------------------------------------------------------------

/// The targets of a rule, or of an update of the targets of rules.
fn targets(variables: Vec<JsonVariable>) -> Built<Targets> {
    let mut targets = Targets::default();
    for (index, v) in variables.into_iter().enumerate() {
        let (exclude, count) = (v.exclude, v.count);
        let var = within(format_args!("variables[{index}]"), var(v, true))?;
        match (exclude, count) {
            (true, _) => targets.excluded.push(var),
            (false, true) => targets.inspected.push(Variable::count(var)),
            (false, false) => targets.inspected.push(var),
        }
    }
    Ok(targets)
}

/// The variable `v`: a target of a rule, or a variable in a text.
fn var(v: JsonVariable, target: bool) -> Built<Variable> {
    if v.exclude && v.count {
        return Err("a variable is excluded or counted, not both".to_string());
    }
    if !target && (v.exclude || v.count) {
        return Err("a variable in a text is not excluded or counted".to_string());
    }
    let selector = match (v.key, v.regex) {
        (None, None) => WrittenKey::None,
        (Some(key), None) => WrittenKey::Name(key),
        (None, Some(regex)) => WrittenKey::Regex(regex),
        (Some(_), Some(_)) => return Err("a variable has a key or a regex, not both".to_string()),
    };
    variable(&v.name, selector)
}

/// The string of `text`: its texts as they are, and its variables.
fn run_time_string(text: Option<Text>) -> Built<RunTimeString> {
    let mut string = RunTimeString::new();
    for part in text.map(|text| text.0).unwrap_or_default() {
        match part {
            Part::Text(text) => string.append_text(&text),
            Part::Variable(v) => string.append_var(var(v, false)?),
        }
    }
    Ok(string)
}

/// `text` when it has no variable: a value that is not a string with
/// macros (of a setting, of an action that takes none).
fn plain(text: Option<Text>) -> Built<Option<String>> {
    let Some(Text(parts)) = text else { return Ok(None) };
    let mut value = String::new();
    for part in parts {
        match part {
            Part::Text(text) => value.push_str(&text),
            Part::Variable(_) => return Err("this value cannot hold a variable".to_string()),
        }
    }
    Ok(Some(value))
}

fn operator(o: JsonOperator, file_name: &str) -> Built<RuleOperator> {
    let param = run_time_string(o.value)?;
    let no_param = param.text().is_empty() && !param.contains_macro();
    let op = operator_spec(&o.name, no_param, no_param)?;
    let op = operator::build(op, &param, file_name)?;
    Ok(RuleOperator::new(op, param, o.negated))
}

/// The actions of a directive.
fn actions(list: Vec<JsonAction>, file_name: &str) -> Built<Vec<ParsedAction>> {
    let mut out = Vec::with_capacity(list.len() + 1);
    for (index, a) in list.into_iter().enumerate() {
        out.push(within(format_args!("actions[{index}]"), action(a, file_name))?);
    }
    Ok(out)
}

fn action(a: JsonAction, file_name: &str) -> Built<ParsedAction> {
    let name = a.name.to_ascii_lowercase();
    if name == "setvar" {
        return setvar(a);
    }
    // Only `setvar` has a key and an operation.
    if a.key.is_some() || a.op.is_some() {
        return Err(format!("the action {} has no `key` and no `op`", a.name));
    }
    if name == "initcol" {
        let collection = a.collection.ok_or("initcol needs a `collection`")?;
        return InitCol::new(&collection, run_time_string(a.value)?).map(other);
    }
    if a.collection.is_some() {
        return Err(format!("the action {} has no `collection`", a.name));
    }
    if name == "chain" {
        return Err("the rule that continues a rule is its `chain`".to_string());
    }
    match seclang::with_macros(&name) {
        Some(new) => Ok(other(new(run_time_string(a.value)?))),
        None => seclang::with_value_with_config(&a.name, plain(a.value)?.as_deref(), file_name),
    }
}

fn setvar(a: JsonAction) -> Built<ParsedAction> {
    let collection = a.collection.ok_or("setvar needs a `collection`")?;
    let destination =
        Destination::parse(&collection).ok_or_else(|| format!("Expecting a variable, got: {collection}"))?;
    let key = run_time_string(Some(a.key.ok_or("setvar needs a `key`")?))?;
    let operation = match (a.op, a.value) {
        (None, None) => SetVarOperation::SetToOne,
        (Some(SetVarOp::Unset), None) => SetVarOperation::Unset,
        (Some(SetVarOp::Unset), Some(_)) => return Err("setvar with the `op` unset has no `value`".to_string()),
        (Some(_), None) => return Err("setvar with this `op` needs a `value`".to_string()),
        (op, value) => {
            let value = run_time_string(value)?;
            match op {
                Some(SetVarOp::Add) => SetVarOperation::Add(value),
                Some(SetVarOp::Subtract) => SetVarOperation::Subtract(value),
                _ => SetVarOperation::Set(value),
            }
        }
    };
    Ok(ParsedAction::Action(RuleAction::SetVar(SetVar::new(destination, key, operation))))
}
