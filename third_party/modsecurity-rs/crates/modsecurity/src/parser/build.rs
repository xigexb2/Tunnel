//! Applying a SecLang configuration: what the directives of the syntax tree
//! (`modsecurity-seclang`, as `parser::syntax`) mean.
//!
//! Each statement is applied as soon as it is read, so that an `Include`d
//! file is loaded in place and the first error stops the load, with the
//! directives before it applied.
//!
//! The grammar only describes the shape of a directive. The names it reads
//! (variables, operators, actions, transformations) are looked up here, in
//! the table of each family; the directives that are a keyword and a value
//! are in `settings.rs`.

use std::borrow::Cow;

use crate::actions::ctl::Change;
use crate::actions::rule_action::RuleAction;
use crate::actions::seclang::{ParsedAction, RuleActions, other, split_actions};
use crate::actions::{self};
use crate::audit_log::AuditLogStatus;
use crate::lua::Lua;
use crate::operators::operator::{self, RuleOperator};
use crate::parser::driver::{Driver, Failed, Position, Res};
use crate::parser::syntax::{
    self, ActionKind, Directive, Modifier, Piece, Selector, SetVarOp, Target, Text, UpdateBy, VarRef,
};
use crate::phases::Phase;
use crate::rule::sec_rule::SecRule;
use crate::rule::{Rule, RuleKind, RuleProperty};
use crate::rules_set::properties::PhaseDefaults;
use crate::run_time_string::RunTimeString;
use crate::utils::system::find_resource;
use crate::variables::variable::{Targets, Variable};
use crate::variables::{VariableError, WrittenKey, new_variable};
use modsecurity_operators::{OperatorSpec, SecLangOperator, seclang_operator};

/// Loads the configuration `data`, read from the file `file` (an index in
/// the driver's file names): each statement is applied before the next is
/// read. `whole_file: false` reads the statements one by one even when
/// the file has no syntax error, as after one (the tests compare both
/// ways).
pub(crate) fn load_with(driver: &mut Driver, data: &[u8], file: usize, whole_file: bool) -> Res<()> {
    let source = syntax::Source::new(data);
    let statements = if whole_file { syntax::statements(&source) } else { syntax::statements_one_by_one(&source) };
    for statement in statements {
        match statement {
            Ok(statement) => apply(driver, file, &source, statement)?,
            Err(e) => {
                let at = position(&source, file, e.span.start);
                return Err(Failed(driver.error_at(at, &syntax_error_message(data, &e), "")));
            }
        }
    }
    Ok(())
}

/// The message of a syntax error in the configuration `data`, in the
/// words of libmodsecurity (the C API gives it to the server, which logs
/// it). The text after `Invalid input:` is the file's, as UTF-8 (as in
/// every other message about the configuration).
fn syntax_error_message(data: &[u8], e: &syntax::SyntaxError) -> String {
    match e.kind {
        syntax::SyntaxErrorKind::UnexpectedEndOfLine => "Unexpected end of line.".to_string(),
        syntax::SyntaxErrorKind::InvalidInput => {
            format!("Invalid input: {}", String::from_utf8_lossy(&data[e.span.start..e.span.end]))
        }
    }
}

fn apply(driver: &mut Driver, file: usize, source: &syntax::Source<'_>, statement: syntax::Statement<'_>) -> Res<()> {
    // The line of the keyword.
    let line = source.position(statement.span.start).line;
    let mut b = Builder { driver, file, source, line, at: statement.span.start, within: String::new() };
    b.directive(statement.directive)
}

/// Where the offset `at` of the file `file` is.
fn position(source: &syntax::Source<'_>, file: usize, at: usize) -> Position {
    let syntax::Position { line, column } = source.position(at);
    Position { file, line, column }
}

/// The text of a piece of the configuration: its bytes, shown as UTF-8.
fn string(t: Text<'_>) -> String {
    t.to_string_lossy().into_owned()
}

pub(super) struct Builder<'d, 't> {
    pub(super) driver: &'d mut Driver,
    pub(super) file: usize,
    pub(super) source: &'d syntax::Source<'t>,
    /// The line of the directive keyword.
    pub(super) line: usize,
    /// Where errors are reported: the directive, or the action being built.
    pub(super) at: usize,
    /// What the messages of the errors start with: which directive of the
    /// file it is, where the file numbers them (`json.rs`).
    pub(super) within: String,
}

impl Builder<'_, '_> {
    /// Fails with `msg`, at the directive or the action being built.
    pub(super) fn fail<T>(&mut self, msg: &str) -> Res<T> {
        let at = position(self.source, self.file, self.at);
        Err(Failed(self.driver.error_at(at, &format!("{}{msg}", self.within), "")))
    }

    /// Fails because the file `name` of the directive could not be opened.
    pub(super) fn fail_to_open<T>(&mut self, name: &str, looked_at: &str) -> Res<T> {
        let at = position(self.source, self.file, self.at);
        let context = format!("{}{name}: Not able to open file. {looked_at}", self.within);
        Err(Failed(self.driver.error_at(at, "", &context)))
    }

    pub(super) fn file_name(&self) -> String {
        self.driver.filename(self.file).to_string()
    }

    /// The rule of the directive being built.
    fn rule(&self, actions: RuleActions, kind: RuleKind) -> Rule {
        Rule::new(actions, self.driver.filename(self.file), self.line, kind)
    }

    /// The rule id `input` that `directive` names.
    pub(super) fn rule_id(&mut self, directive: &str, input: &str) -> Res<crate::rule::id::Id> {
        match crate::rule::id::parse(input) {
            Some(id) => Ok(id),
            None => self.fail(&format!(
                "{directive}: failed to load:The input \"{input}\" does not seems to be a valid rule id.. "
            )),
        }
    }

    fn directive(&mut self, directive: Directive<'_>) -> Res<()> {
        match directive {
            Directive::Rule { variables, operator, actions } => {
                let vars = self.targets(&variables)?.of_rule();
                let op = self.operator(&operator)?;
                let actions = match actions {
                    Some(list) => self.actions(&list)?,
                    None => Vec::new(),
                };
                self.sec_rule(vars, op, actions)
            }
            Directive::Action(list) => {
                let actions = self.actions(&list)?;
                self.sec_action(actions)
            }
            Directive::Script { path, actions } => {
                if !path.quoted && !path.text.bytes().iter().all(|&c| syntax::setting::is_path(c)) {
                    return self.fail(&format!("Invalid input: {}", string(path.text)));
                }
                let Some(list) = actions else {
                    return self.fail("SecRuleScript needs actions.");
                };
                let actions = self.actions(&list)?;
                self.sec_rule_script(&string(path.text), actions)
            }
            Directive::DefaultAction(list) => {
                let list = self.actions(&list)?;
                self.sec_default_action(list)
            }
            Directive::UpdateTarget { by, selector, variables } => {
                let targets = self.targets(&variables)?;
                self.update_targets(by, &string(selector.text), targets)
            }
            Directive::UpdateAction { id, actions } => {
                let rule_id = self.rule_id("SecRuleUpdateActionById", &string(id.text))?;
                let actions = self.actions(&actions)?;
                self.update_actions(rule_id, actions)
            }
            Directive::Setting { keyword, rest, value } => self.setting(keyword, rest, value),
        }
    }

    // -----------------------------------------------------------------------
    // The directives, from their parts: what each does, however it is
    // written (`json.rs` applies its directives with them too)
    // -----------------------------------------------------------------------

    /// `SecRule`
    pub(super) fn sec_rule(
        &mut self,
        variables: Vec<Variable>,
        operator: RuleOperator,
        actions: Vec<ParsedAction>,
    ) -> Res<()> {
        self.uses(&actions);
        let rule = self.rule(split_actions(actions), RuleKind::SecRule(SecRule::new(operator, variables)));
        self.challenge_phase(rule.phase(), rule.actions().disruptive())?;
        self.driver.add_sec_rule(rule).map_err(Failed)
    }

    /// `SecAction`
    pub(super) fn sec_action(&mut self, actions: Vec<ParsedAction>) -> Res<()> {
        self.uses(&actions);
        let rule = self.rule(split_actions(actions), RuleKind::SecAction);
        self.challenge_phase(rule.phase(), rule.actions().disruptive())?;
        self.driver.add_rule(rule);
        Ok(())
    }

    /// `SecRuleScript`
    pub(super) fn sec_rule_script(&mut self, path: &str, actions: Vec<ParsedAction>) -> Res<()> {
        self.uses(&actions);
        let lookup = find_resource(path, &self.file_name());
        let Some(script_path) = lookup.path else {
            return self.fail(&format!("Failed to load script: Script not found: {}", lookup.looked_at));
        };
        let script = match Lua::compile(&script_path) {
            Ok(script) => RuleKind::SecRuleScript(script),
            Err(err) => return self.fail(&format!("Failed to load script: {}", err)),
        };
        let r = self.rule(split_actions(actions), script);
        self.challenge_phase(r.phase(), r.actions().disruptive())?;
        // A rule as a `SecRule` is: it continues an open chain (or
        // starts one), and needs an id of its own.
        self.driver.add_sec_rule(r).map_err(Failed)
    }

    /// `SecRuleUpdateTargetById`, `...ByTag` and `...ByMsg`
    pub(super) fn update_targets(&mut self, by: UpdateBy, selector: &str, targets: Targets) -> Res<()> {
        let exceptions = &mut self.driver.rules.properties.exceptions;
        match by {
            UpdateBy::Tag => exceptions.update_targets_by_tag(selector, targets),
            UpdateBy::Msg => exceptions.update_targets_by_msg(selector, targets),
            UpdateBy::Id => {
                let rule_id = self.rule_id("SecRuleUpdateTargetById", selector)?;
                self.driver.rules.properties.exceptions.update_targets_by_id(rule_id, targets);
            }
        }
        Ok(())
    }

    /// `SecRuleUpdateActionById`
    pub(super) fn update_actions(&mut self, rule_id: crate::rule::id::Id, actions: Vec<ParsedAction>) -> Res<()> {
        self.uses(&actions);
        // The properties make a rule what it is (`id`, `phase`,
        // `chain`, `rev`, ...): a loaded rule cannot be given another.
        let parsed = split_actions(actions);
        if let Some(p) = parsed.properties.first() {
            return self
                .fail(&format!("SecRuleUpdateActionById: the action `{}' of a rule cannot be updated. ", p.name()));
        }
        self.driver.rules.properties.exceptions.update_actions_by_id(rule_id, parsed.actions, parsed.transformations);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Variables
    // -----------------------------------------------------------------------

    fn targets(&mut self, targets: &[Target<'_>]) -> Res<Targets> {
        let mut list = Targets::default();
        for t in targets {
            // A quote opens a quoted key or regular expression: what the
            // grammar took as neither is a mistake (`ARGS:'id`,
            // `ARGS:'id'x`, `ARGS:'/a'`), not a key with a quote in it.
            if let Selector::Key(key) = t.var.selector
                && key.bytes().first() == Some(&b'\'')
            {
                return self.fail(&format!("Invalid collection key selector: {}", string(key)));
            }
            let var = self.var(&t.var)?;
            match t.modifier {
                Some(Modifier::Exclusion) => list.excluded.push(var),
                Some(Modifier::Count) => list.inspected.push(Variable::count(var)),
                None => list.inspected.push(var),
            }
        }
        Ok(list)
    }

    /// A rule target or a macro variable.
    fn var(&mut self, v: &VarRef<'_>) -> Res<Variable> {
        let selector = match v.selector {
            Selector::None => WrittenKey::None,
            Selector::Key(k) => WrittenKey::Name(self.utf8(v.name, k)?),
            Selector::Regex(r) => WrittenKey::Regex(self.utf8(v.name, r)?),
        };
        variable(v.name, selector).or_else(|error| self.fail(&error))
    }

    /// The key or the regular expression of a target, which must be
    /// UTF-8: keys are compared as text, and a byte that is not of a UTF-8
    /// character would be replaced with U+FFFD, a key no request has.
    fn utf8(&mut self, name: &str, t: Text<'_>) -> Res<String> {
        match std::str::from_utf8(&t.bytes()) {
            Ok(text) => Ok(text.to_string()),
            Err(_) => self.fail(&format!("The key of {name}:{} is not UTF-8", string(t))),
        }
    }

    /// The parameter of an operator other than a regular expression.
    /// Between double quotes, `\"` is a quote (the C++ scanner kept the
    /// backslash, upstream issue 3750).
    fn param(&mut self, o: &syntax::Operator<'_>, pieces: &[Piece<'_>]) -> Res<RunTimeString> {
        if o.quoted {
            self.string_of(pieces, |text| Cow::Owned(unescape_quotes(text)))
        } else {
            self.run_time_string(pieces)
        }
    }

    fn run_time_string(&mut self, pieces: &[Piece<'_>]) -> Res<RunTimeString> {
        self.string_of(pieces, |text| Cow::Borrowed(text))
    }

    /// The string of `pieces`: their macros, and their text as `text`
    /// reads it.
    fn string_of(&mut self, pieces: &[Piece<'_>], text: fn(&[u8]) -> Cow<'_, [u8]>) -> Res<RunTimeString> {
        let mut r = RunTimeString::new();
        for p in pieces {
            match p {
                Piece::Text(t) => r.append_bytes(&text(&t.bytes())),
                Piece::Macro { var: v, .. } => {
                    let var = self.var(v)?;
                    r.append_var(var);
                }
            }
        }
        Ok(r)
    }

    // -----------------------------------------------------------------------
    // Operators
    // -----------------------------------------------------------------------

    fn operator(&mut self, o: &syntax::Operator<'_>) -> Res<RuleOperator> {
        let (op, param) = match o.name {
            // A bare parameter is a regular expression.
            None => {
                if o.param.is_empty() {
                    return self.fail("Expecting an operator or a regular expression.");
                }
                // `"@lt' 3"`: an operator name followed by something else
                // than a space.
                let raw = o.raw.bytes();
                if raw.first() == Some(&b'@') && raw.get(1).is_some_and(u8::is_ascii_alphabetic) {
                    return self.fail(&format!("Unknown operator: {}", string(o.raw)));
                }
                (OperatorSpec::rx(), self.run_time_string(&o.param)?)
            }
            Some(name) => {
                let op = match operator_spec(name, o.param.is_empty(), blank_param(o)) {
                    Ok(op) => op,
                    Err(error) => return self.fail(&error),
                };
                let param = if op.regex_param {
                    // PCRE already reads `\"` as `"`; the parameter is
                    // kept as written (it is shown in the logs).
                    self.run_time_string(&o.param)?
                } else {
                    self.param(o, &o.param)?
                };
                (op, param)
            }
        };
        match operator::build(op, &param, &self.file_name()) {
            Ok(op) => Ok(RuleOperator::new(op, param, o.negated)),
            Err(error) => self.fail(&error),
        }
    }

    // -----------------------------------------------------------------------
    // Actions
    // -----------------------------------------------------------------------

    fn actions(&mut self, list: &[syntax::Action<'_>]) -> Res<Vec<ParsedAction>> {
        let mut out = Vec::with_capacity(list.len());
        for a in list {
            self.at = a.span.start;
            let built = match &a.kind {
                ActionKind::Plain { name, text } => {
                    actions::seclang::plain_with_config(name, &string(*text), &self.file_name())
                }
                ActionKind::Macro { name, value } => {
                    let z = self.run_time_string(value)?;
                    match actions::seclang::with_macros(name) {
                        Some(new) => Ok(other(new(z))),
                        None => Err(format!("Expecting an action, got: {name}")),
                    }
                }
                ActionKind::InitCol { collection, value } => {
                    let z = self.run_time_string(value)?;
                    actions::init_col::InitCol::new(collection, z).map(other)
                }
                ActionKind::SetVar { unset, collection, key, op } => Ok(self.setvar(*unset, collection, key, op)?),
            };
            match built {
                Ok(a) => out.push(a),
                Err(error) => return self.fail(&error),
            }
        }
        Ok(out)
    }

    fn setvar(
        &mut self,
        unset: bool,
        collection: &str,
        key: &[Piece<'_>],
        op: &Option<(SetVarOp, Vec<Piece<'_>>)>,
    ) -> Res<ParsedAction> {
        use crate::actions::set_var::{Destination, SetVar, SetVarOperation};
        let Some(collection) = Destination::parse(collection) else {
            return self.fail(&format!("Expecting a variable, got: {}", collection));
        };
        let key = self.run_time_string(key)?;
        let operation = match op {
            _ if unset => SetVarOperation::Unset,
            None => SetVarOperation::SetToOne,
            Some((o, value)) => {
                let value = self.run_time_string(value)?;
                match o {
                    SetVarOp::Add => SetVarOperation::Add(value),
                    SetVarOp::Subtract => SetVarOperation::Subtract(value),
                    SetVarOp::Set => SetVarOperation::Set(value),
                }
            }
        };
        Ok(ParsedAction::Action(RuleAction::SetVar(SetVar::new(collection, key, operation))))
    }

    /// What the configuration needs for the actions of a directive:
    /// `ctl:auditEngine` needs the audit log set up even when
    /// `SecAuditEngine` is off.
    fn uses(&mut self, actions: &[ParsedAction]) {
        let turns_audit_on = |a: &ParsedAction| {
            matches!(a, ParsedAction::Action(RuleAction::Ctl(c))
                if matches!(c.change(), Change::AuditEngine(status) if *status != AuditLogStatus::Off))
        };
        if actions.iter().any(turns_audit_on) {
            self.driver.rules.properties.audit_log.set_ctl_audit_engine_active();
        }
    }

    /// `challenge` answers the request with a page, before its response: a
    /// rule of a later phase cannot have it (nor `block` there, through
    /// `SecDefaultAction`).
    fn challenge_phase(&mut self, phase: Phase, disruptive: Option<&RuleAction>) -> Res<()> {
        if phase > Phase::RequestBody && matches!(disruptive, Some(RuleAction::Challenge(_))) {
            return self.fail(&format!(
                "The action challenge is for the phases of the request (1 and 2), not phase {}.",
                phase.number()
            ));
        }
        Ok(())
    }

    /// `SecDefaultAction`
    pub(super) fn sec_default_action(&mut self, list: Vec<ParsedAction>) -> Res<()> {
        self.uses(&list);
        let mut has_disruptive = false;
        let mut defaults = PhaseDefaults::default();
        let mut phase = Phase::RequestHeaders;
        for parsed in list {
            match parsed {
                // The phase it is for; no other property of a rule.
                ParsedAction::Property(RuleProperty::Phase(defined)) => phase = defined,
                ParsedAction::Property(p) => {
                    let msg = format!("The action '{}' is not suitable to be part of the SecDefaultActions", p.name());
                    return self.fail(&msg);
                }
                ParsedAction::Transformation(t) if t.is_none() => {
                    return self.fail("The transformation none is not suitable to be part of the SecDefaultActions");
                }
                ParsedAction::Transformation(t) => defaults.transformations.push(t),
                ParsedAction::Action(a) => {
                    if a.is_disruptive() && !matches!(a, RuleAction::Block(_)) {
                        has_disruptive = true;
                    }
                    defaults.actions.push(std::sync::Arc::new(a));
                }
            }
        }
        if !has_disruptive {
            return self.fail("SecDefaultAction must specify a disruptive action.");
        }
        let disruptive = defaults.actions.iter().map(|a| &**a).rfind(|a| a.is_disruptive());
        self.challenge_phase(phase, disruptive)?;
        if self.driver.has_default_actions(phase) {
            let msg = format!(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase {} was informed already.",
                phase.number()
            );
            return self.fail(&msg);
        }
        self.driver.rules.properties.default_actions[phase.index()] = defaults;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The parts of a rule, from their names
// ---------------------------------------------------------------------------

/// The variable `name` with `selector`: a rule target or a macro.
pub(super) fn variable(name: &str, selector: WrittenKey) -> Result<Variable, String> {
    if name.eq_ignore_ascii_case("WEBSERVER_ERROR_LOG") {
        return Err("Variable VARIABLE_WEBSERVER_ERROR_LOG is not supported by libModSecurity".to_string());
    }
    new_variable(name, selector).map_err(|error| match error {
        VariableError::Unknown => format!("Expecting a variable, got: {name}"),
        e @ VariableError::InvalidRegex(_) => e.to_string(),
    })
}

/// The operator `name` (without its `@`), for a parameter that is empty
/// (`no_param`) or, for an operator that takes none, blank.
pub(super) fn operator_spec(name: &str, no_param: bool, blank_param: bool) -> Result<&'static OperatorSpec, String> {
    match seclang_operator(name) {
        None => Err(format!("Unknown operator: @{name}")),
        Some(SecLangOperator::NotSupported(name)) => Err(format!("Operator: {name} is not yet supported.")),
        Some(SecLangOperator::Supported(op)) if !op.takes_param && !blank_param => {
            Err(format!("The operator @{} takes no parameter.", op.name))
        }
        Some(SecLangOperator::Supported(op)) => match op.unavailable {
            Some(unavailable) => Err(unavailable.to_string()),
            None if op.takes_param && no_param => Err(format!("The operator {} needs a parameter.", op.name)),
            None => Ok(op),
        },
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// `\"` -> `"`, reading the backslashes as the grammar does: `\\` is two
/// characters of text (so `\\"` ends a quoted text, and `\\\"` is `\\"`).
pub(super) fn unescape_quotes(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match (text[i], text.get(i + 1)) {
            (b'\\', Some(b'\\')) => {
                out.extend_from_slice(b"\\\\");
                i += 2;
            }
            (b'\\', Some(b'"')) => {
                out.push(b'"');
                i += 2;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Whether the parameter of an operator is empty: nothing, or (between
/// quotes) only spaces, which an operator without a parameter allows before
/// the closing quote.
fn blank_param(o: &syntax::Operator<'_>) -> bool {
    o.param.iter().all(|p| matches!(p, Piece::Text(t) if o.quoted && t.bytes().iter().all(|&c| c == b' ')))
}
