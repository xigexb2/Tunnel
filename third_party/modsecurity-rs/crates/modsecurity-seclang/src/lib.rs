//! The SecLang configuration syntax: the `pest` grammar in `seclang.pest`
//! and the syntax tree it produces.
//!
//! [`statements`] reads a configuration: its [`Statement`]s, in order, up
//! to the first syntax error. Their [`Directive`]s borrow the [`Source`].
//! Every node
//! of the tree (a statement, a target, a variable, an operator, a value,
//! an action, a macro) and a syntax error has a [`Span`]: offsets in the
//! bytes of the file, which [`Source::position`] gives as a line and a
//! column. This crate knows
//! the shape of the language, not what its names mean: which variables,
//! operators and actions exist is decided by whoever reads the tree (the
//! ModSecurity engine; a linter or a formatter could be another).
//!
//! Configuration files are bytes. They are given to the grammar as text with
//! one `char` per byte (Latin-1), so that any byte is accepted where the
//! grammar accepts "any character". The content of the tree (values, keys,
//! operator parameters, the text of actions) is a [`Text`], whose only way
//! to the content is [`Text::bytes`]: the original bytes. Names (of
//! directives, variables, operators, actions, collections) are ASCII by the
//! grammar, and plain `&str`.
//!
//! ```
//! use modsecurity_seclang::{Directive, Source, statements};
//!
//! let source = Source::new(b"SecRule ARGS \"@rx attack\" \"id:1,deny\"\n");
//! let mut statements = statements(&source);
//! let statement = statements.next().unwrap().unwrap();
//! assert!(matches!(statement.directive, Directive::Rule { .. }));
//! assert!(statements.next().is_none());
//! ```

#![forbid(unsafe_code)]

// The code `pest_derive` generates without pest's `std` feature names
// `::alloc`.
extern crate alloc;

pub mod setting;

pub use setting::{Refused, SettingValue};

use pest::Parser;
use pest::iterators::{Pair, Pairs};
use pest_derive::Parser;

#[derive(Parser)]
#[grammar = "seclang.pest"]
struct SecLang;

/// A configuration: its bytes, and the text the grammar reads, with one
/// `char` per byte.
pub struct Source<'a> {
    text: std::borrow::Cow<'a, str>,
    /// The offsets in the file of its bytes above 0x7f, in order: each is
    /// two bytes of `text`. Empty for an ASCII file, whose text is itself.
    high: Vec<usize>,
    /// The offsets in the file of its line feeds, in order.
    line_feeds: Vec<usize>,
}

/// A line and a column of a configuration, from 1. The column counts the
/// bytes of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl<'a> Source<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        let line_feeds = memchr::memchr_iter(b'\n', bytes).collect();
        // ASCII is its own Latin-1 text (the usual case): no copy.
        match std::str::from_utf8(bytes) {
            Ok(s) if s.is_ascii() => Source { text: std::borrow::Cow::Borrowed(s), high: Vec::new(), line_feeds },
            _ => Source {
                text: std::borrow::Cow::Owned(bytes.iter().map(|&b| char::from(b)).collect()),
                high: (0..bytes.len()).filter(|&i| !bytes[i].is_ascii()).collect(),
                line_feeds,
            },
        }
    }

    /// The line and the column of the offset `at` of the file (a line feed
    /// is the last byte of its line).
    pub fn position(&self, at: usize) -> Position {
        let line = self.line_feeds.partition_point(|&f| f < at);
        let line_start = if line == 0 { 0 } else { self.line_feeds[line - 1] + 1 };
        Position { line: line + 1, column: at - line_start + 1 }
    }

    /// The text the grammar reads.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The offset in the file of the offset `at` of the text.
    fn file_offset(&self, at: usize) -> usize {
        // The `i`th byte above 0x7f is at `high[i] + i` in the text: how
        // many are before `at`.
        let (mut lo, mut hi) = (0, self.high.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.high[mid] + mid < at { lo = mid + 1 } else { hi = mid }
        }
        at - lo
    }
}

/// A piece of the content of a configuration: a value, a key, an operator
/// parameter, the text of an action. It is a piece of the text the grammar
/// read (one `char` per byte of the file), which is not the file's text
/// when the file is not ASCII: the content is had through [`Text::bytes`]
/// (or [`Text::to_string_lossy`]) only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Text<'a>(&'a str);

impl<'a> Text<'a> {
    /// The bytes of the file.
    pub fn bytes(self) -> std::borrow::Cow<'a, [u8]> {
        if self.0.is_ascii() {
            return std::borrow::Cow::Borrowed(self.0.as_bytes());
        }
        // Every char of a `Source` is below 256.
        std::borrow::Cow::Owned(self.0.chars().map(|c| c as u8).collect())
    }

    /// The bytes of the file as UTF-8 (each byte that is not of a UTF-8
    /// character replaced with U+FFFD).
    pub fn to_string_lossy(self) -> std::borrow::Cow<'a, str> {
        if self.0.is_ascii() {
            return std::borrow::Cow::Borrowed(self.0);
        }
        std::borrow::Cow::Owned(String::from_utf8_lossy(&self.bytes()).into_owned())
    }

    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Text<'_> {
    /// The bytes of the file, as a byte string.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "b\"{}\"", self.bytes().escape_ascii())
    }
}

/// One directive of a configuration.
///
/// The actions of `SecRule` and `SecRuleScript` are optional: `None` when
/// the directive has no action list, which is not the same as an empty
/// one (`""`): `SecRuleScript` needs a list, which may be empty.
#[derive(Debug)]
pub enum Directive<'a> {
    /// `SecRule VARIABLES OPERATOR [ACTIONS]`
    Rule { variables: Vec<Target<'a>>, operator: Operator<'a>, actions: Option<Vec<Action<'a>>> },
    /// `SecRuleScript PATH [ACTIONS]`
    Script { path: Value<'a>, actions: Option<Vec<Action<'a>>> },
    /// `SecAction ACTIONS`
    Action(Vec<Action<'a>>),
    /// `SecDefaultAction ACTIONS`
    DefaultAction(Vec<Action<'a>>),
    /// `SecRuleUpdateTargetBy{Id,Tag,Msg} SELECTOR VARIABLES`
    UpdateTarget { by: UpdateBy, selector: Value<'a>, variables: Vec<Target<'a>> },
    /// `SecRuleUpdateActionById ID ACTIONS`
    UpdateAction { id: Value<'a>, actions: Vec<Action<'a>> },
    /// Every other directive: a keyword and the rest of its line (after the
    /// keyword, up to the line end), e.g. `SecRuleEngine` and ` On`, and
    /// the value read from it in the form of the directive
    /// ([`setting::SETTINGS`]), or why it is not one.
    Setting { keyword: &'a str, rest: Text<'a>, value: Result<SettingValue<'a>, Refused<'a>> },
}

/// What `SecRuleUpdateTargetBy...` selects rules by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateBy {
    Id,
    Tag,
    Msg,
}

/// A directive value, without the white space and the quotes around it.
#[derive(Debug, Clone, Copy)]
pub struct Value<'a> {
    pub text: Text<'a>,
    /// Whether it is written in double quotes.
    pub quoted: bool,
    /// The value as written, quotes included.
    pub span: Span,
}

/// A rule target: a variable, possibly excluded (`!`) or counted (`&`).
#[derive(Debug)]
pub struct Target<'a> {
    pub modifier: Option<Modifier>,
    pub var: VarRef<'a>,
    /// The target as written, the modifier included.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modifier {
    /// `!VAR`
    Exclusion,
    /// `&VAR`
    Count,
}

/// A variable reference: `ARGS`, `ARGS:foo`, `ARGS:/regex/`.
#[derive(Debug)]
pub struct VarRef<'a> {
    pub name: &'a str,
    pub selector: Selector<'a>,
    /// The name and the selector.
    pub span: Span,
}

#[derive(Debug)]
pub enum Selector<'a> {
    None,
    Key(Text<'a>),
    Regex(Text<'a>),
}

/// A piece of a string that may contain `%{VAR}` macros.
#[derive(Debug)]
pub enum Piece<'a> {
    Text(Text<'a>),
    /// `%{VAR}`: the variable, and the macro as written.
    Macro {
        var: VarRef<'a>,
        span: Span,
    },
}

/// The operator of a `SecRule`.
#[derive(Debug)]
pub struct Operator<'a> {
    pub negated: bool,
    /// The operator name without `@`; `None` for a bare parameter (a regex).
    pub name: Option<&'a str>,
    pub param: Vec<Piece<'a>>,
    /// The operator as written (after `!`, without the quotes).
    pub raw: Text<'a>,
    pub quoted: bool,
    /// The operator as written, `!` and quotes included.
    pub span: Span,
}

/// An action, and where it is written.
#[derive(Debug)]
pub struct Action<'a> {
    pub kind: ActionKind<'a>,
    pub span: Span,
}

/// What an action is. The grammar reads the actions whose value holds
/// macros or names a variable (`msg`, `logdata`, `setvar`, `initcol`, ...),
/// so that their macros are in the tree. The value of every other action
/// is left as written, a [`Plain`](ActionKind::Plain) text: `t:none`,
/// `ctl:ruleRemoveTargetById=1;ARGS:a`, `phase:2`, `id:1`. Their syntax is
/// each action's, which the reader of the tree knows (the engine reads
/// them when it builds them).
#[derive(Debug)]
pub enum ActionKind<'a> {
    /// `name` or `name:value`; `text` is the whole action as written.
    Plain { name: &'a str, text: Text<'a> },
    /// `msg:...`, `tag:...`, `logdata:...`, ...: a value with macros.
    Macro { name: &'a str, value: Vec<Piece<'a>> },
    /// `initcol:COLLECTION=VALUE`
    InitCol { collection: &'a str, value: Vec<Piece<'a>> },
    /// `setvar:[!]COLLECTION.KEY[=VALUE|=+VALUE|=-VALUE]`
    SetVar { unset: bool, collection: &'a str, key: Vec<Piece<'a>>, op: Option<(SetVarOp, Vec<Piece<'a>>)> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetVarOp {
    Set,
    Add,
    Subtract,
}

/// A directive read by [`statements`]: what it is,
/// and where it is written (from its keyword to the end of its last line,
/// without the line end).
#[derive(Debug)]
pub struct Statement<'a> {
    pub directive: Directive<'a>,
    pub span: Span,
}

/// A piece of a configuration: the offsets `start..end` in the bytes of the
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// A syntax error: where the grammar stopped, and why. The words of an
/// error message are the reader's (the engine's are those of
/// libmodsecurity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    /// From where the grammar stopped to the end of that line.
    pub span: Span,
    pub kind: SyntaxErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// The line (or the text) ended where the directive needs more: the
    /// span is empty.
    UnexpectedEndOfLine,
    /// The grammar takes nothing that starts here: the span is the text
    /// that is left on the line.
    InvalidInput,
}

/// Reads the statements of a configuration, in order: each is read when
/// it is asked for, and the first syntax error ends them.
///
/// A whole configuration is read at once, which is the fastest. When it
/// has a syntax error, the statements before the error are read one by
/// one instead (with the blank lines and comments before each), each when
/// it is asked for: a reader that applies each statement before it asks
/// for the next applies those before the error, in order, and stops at the
/// first that fails (as ModSecurity does, when the error is after an
/// `Include` that fails, for instance).
pub fn statements<'s, 'a>(source: &'s Source<'a>) -> Statements<'s, 'a> {
    let read = match SecLang::parse(Rule::file, source.text()) {
        Ok(file) => Read::Whole(file.into_iter().next().expect("a file").into_inner()),
        Err(_) => Read::OneByOne { from: 0 },
    };
    Statements { source, read }
}

/// [`statements`], read one by one even when the configuration has no
/// syntax error: the tests compare both reads.
#[doc(hidden)]
pub fn statements_one_by_one<'s, 'a>(source: &'s Source<'a>) -> Statements<'s, 'a> {
    Statements { source, read: Read::OneByOne { from: 0 } }
}

/// The statements of a configuration ([`statements`]), and the syntax
/// error that ends them.
pub struct Statements<'s, 'a> {
    source: &'s Source<'a>,
    read: Read<'s>,
}

enum Read<'s> {
    /// The configuration, read at once: the pairs of its statements.
    Whole(Pairs<'s, Rule>),
    /// The next statement is read from the offset `from` of the text.
    OneByOne { from: usize },
    /// After a syntax error.
    Done,
}

impl Statements<'_, '_> {
    /// Whether the configuration was read at once (it has no syntax
    /// error): the tests check that reading it one by one agrees.
    #[doc(hidden)]
    pub fn at_once(&self) -> bool {
        matches!(self.read, Read::Whole(_))
    }
}

impl<'s> Iterator for Statements<'s, '_> {
    type Item = Result<Statement<'s>, SyntaxError>;

    fn next(&mut self) -> Option<Self::Item> {
        let source = self.source;
        match &mut self.read {
            Read::Whole(pairs) => pairs
                .by_ref()
                .filter(|p| p.as_rule() == Rule::directive_statement)
                .find_map(|p| statement_from_pair(source, 0, p).0)
                .map(Ok),
            &mut Read::OneByOne { from } => {
                let pair = match SecLang::parse(Rule::statement, &source.text()[from..]) {
                    Ok(mut pairs) => pairs.next().expect("a statement"),
                    Err(e) => {
                        self.read = Read::Done;
                        return Some(Err(syntax_error(source, from, &e)));
                    }
                };
                // A statement, or the end of the text.
                match statement_from_pair(source, from, pair) {
                    (Some(statement), end) => {
                        assert!(end > from, "no progress at {from}");
                        self.read = Read::OneByOne { from: end };
                        Some(Ok(statement))
                    }
                    (None, _) => {
                        self.read = Read::Done;
                        None
                    }
                }
            }
            Read::Done => None,
        }
    }
}

/// A statement from its pair, whose spans are relative to the offset
/// `base` of the text. The end it returns is an offset of the text.
fn statement_from_pair<'s>(
    source: &Source<'_>,
    base: usize,
    statement: Pair<'s, Rule>,
) -> (Option<Statement<'s>>, usize) {
    let end = base + statement.as_span().end();
    let inner = statement.into_inner().find(|p| {
        matches!(
            p.as_rule(),
            Rule::sec_rule
                | Rule::sec_rule_script
                | Rule::sec_action
                | Rule::sec_default_action
                | Rule::update_target
                | Rule::update_action
                | Rule::setting
        )
    });
    let Some(inner) = inner else {
        return (None, end);
    };
    let at = At { source, base };
    let span = at.span(&inner);
    (Some(Statement { directive: directive(inner, at), span }), end)
}

/// Where the spans of pairs are: relative to the offset `base` of the text
/// of `source`.
#[derive(Clone, Copy)]
struct At<'s, 'a> {
    source: &'s Source<'a>,
    base: usize,
}

impl At<'_, '_> {
    /// Where `pair` is in the file.
    fn span(self, pair: &Pair<'_, Rule>) -> Span {
        let span = pair.as_span();
        Span {
            start: self.source.file_offset(self.base + span.start()),
            end: self.source.file_offset(self.base + span.end()),
        }
    }
}

/// The error where pest stopped, at an offset relative to the offset
/// `from` of the text.
fn syntax_error(source: &Source<'_>, from: usize, e: &pest::error::Error<Rule>) -> SyntaxError {
    let text = source.text();
    let start = from
        + match e.location {
            pest::error::InputLocation::Pos(p) => p,
            pest::error::InputLocation::Span((s, _)) => s,
        };
    let end = text[start..].find(['\n', '\r']).map_or(text.len(), |n| start + n);
    let kind = if start == end { SyntaxErrorKind::UnexpectedEndOfLine } else { SyntaxErrorKind::InvalidInput };
    SyntaxError { span: Span { start: source.file_offset(start), end: source.file_offset(end) }, kind }
}

/// The directive of a statement.
fn directive<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Directive<'s> {
    let rule = pair.as_rule();
    let mut inner = pair.into_inner();
    match rule {
        Rule::sec_rule => {
            let variables = targets(inner.next().expect("variables"), at);
            let operator = operator(inner.next().expect("operator"), at);
            let actions = inner.next().map(|a| actions(a, at));
            Directive::Rule { variables, operator, actions }
        }
        Rule::sec_rule_script => {
            let path = value(inner.next().expect("path"), at);
            let actions = inner.next().map(|a| actions(a, at));
            Directive::Script { path, actions }
        }
        Rule::sec_action | Rule::sec_default_action => {
            let list = actions(inner.next().expect("actions"), at);
            if rule == Rule::sec_action { Directive::Action(list) } else { Directive::DefaultAction(list) }
        }
        Rule::update_target => {
            let by = match inner.next().expect("by").as_str().to_ascii_lowercase().as_str() {
                "id" => UpdateBy::Id,
                "tag" => UpdateBy::Tag,
                "msg" => UpdateBy::Msg,
                by => unreachable!("`update_by` is Id, Tag or Msg: {by}"),
            };
            inner.next().expect("separator");
            let selector = value(inner.next().expect("selector"), at);
            let variables = targets(inner.next().expect("variables"), at);
            Directive::UpdateTarget { by, selector, variables }
        }
        Rule::update_action => {
            inner.next().expect("separator");
            let id = value(inner.next().expect("id"), at);
            let actions = actions(inner.next().expect("actions"), at);
            Directive::UpdateAction { id, actions }
        }
        Rule::setting => {
            let keyword = inner.next().expect("keyword").as_str();
            let rest = Text(inner.next().map_or("", |r| r.as_str()));
            Directive::Setting { keyword, rest, value: setting::value(keyword, rest) }
        }
        r => unreachable!("not a directive: {r:?}"),
    }
}

/// The value of a `value` or `update_value` pair.
fn value<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Value<'s> {
    let span = at.span(&pair);
    let inner = pair.into_inner().next().expect("a value");
    let quoted = inner.as_rule() == Rule::quoted;
    let text = match inner.as_rule() {
        Rule::quoted | Rule::single_quoted_word => inner.into_inner().next().map_or("", |t| t.as_str()),
        _ => inner.as_str(),
    };
    Value { text: Text(text), quoted, span }
}

fn targets<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Vec<Target<'s>> {
    pair.into_inner()
        .map(|target| {
            let span = at.span(&target);
            let mut modifier = None;
            let mut var = None;
            for p in target.into_inner() {
                match p.as_rule() {
                    Rule::modifier => {
                        modifier = Some(if p.as_str() == "!" { Modifier::Exclusion } else { Modifier::Count })
                    }
                    _ => var = Some(var_ref(p, at)),
                }
            }
            Target { modifier, var: var.expect("a variable"), span }
        })
        .collect()
}

/// The variable reference of a `var_ref` or `macro_var` pair.
fn var_ref<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> VarRef<'s> {
    let span = at.span(&pair);
    let mut inner = pair.into_inner();
    let name = inner.next().expect("a name").as_str();
    let selector = match inner.next() {
        None => Selector::None,
        Some(p) => match p.as_rule() {
            Rule::regex | Rule::regex_quoted | Rule::macro_regex => {
                Selector::Regex(Text(p.into_inner().next().expect("regex text").as_str()))
            }
            Rule::key_quoted => Selector::Key(Text(p.into_inner().next().expect("key text").as_str())),
            _ => Selector::Key(Text(p.as_str())),
        },
    };
    VarRef { name, selector, span }
}

fn pieces<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Vec<Piece<'s>> {
    pair.into_inner()
        .map(|p| match p.as_rule() {
            Rule::macro_ref => {
                Piece::Macro { span: at.span(&p), var: var_ref(p.into_inner().next().expect("macro variable"), at) }
            }
            _ => Piece::Text(Text(p.as_str())),
        })
        .collect()
}

fn operator<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Operator<'s> {
    let span = at.span(&pair);
    let mut op = Operator { negated: false, name: None, param: Vec::new(), raw: Text(""), quoted: false, span };
    for p in pair.into_inner() {
        match p.as_rule() {
            Rule::negated => op.negated = true,
            Rule::op_raw_q | Rule::op_raw_s => {
                op.quoted = p.as_rule() == Rule::op_raw_q;
                op.raw = Text(p.as_str());
                for q in p.into_inner() {
                    match q.as_rule() {
                        Rule::op_name => op.name = Some(q.into_inner().next().expect("operator name").as_str()),
                        _ => op.param = pieces(q, at),
                    }
                }
            }
            r => unreachable!("not part of an operator: {r:?}"),
        }
    }
    op
}

fn actions<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Vec<Action<'s>> {
    pair.into_inner().map(|p| action(p, at)).collect()
}

fn action<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Action<'s> {
    let span = at.span(&pair);
    let kind = match pair.as_rule() {
        Rule::plain_action => {
            let name = pair.clone().into_inner().next().expect("an action name").as_str();
            ActionKind::Plain { name, text: Text(pair.as_str()) }
        }
        Rule::macro_action => {
            let mut inner = pair.into_inner();
            let name = inner.next().expect("an action name").as_str();
            ActionKind::Macro { name, value: inner.next().map(|v| pieces(v, at)).unwrap_or_default() }
        }
        Rule::initcol => {
            let mut inner = pair.into_inner();
            inner.next().expect("initcol:");
            let collection = inner.next().expect("a collection").as_str();
            ActionKind::InitCol { collection, value: inner.next().map(|v| pieces(v, at)).unwrap_or_default() }
        }
        Rule::setvar => {
            let body = pair.into_inner().next().expect("setvar body");
            let mut unset = false;
            let mut collection = "";
            let mut key = Vec::new();
            let mut op_kind = None;
            let mut op_value = Vec::new();
            for p in body.into_inner() {
                match p.as_rule() {
                    Rule::unset => unset = true,
                    Rule::setvar_target | Rule::setvar_target_q => {
                        let mut t = p.into_inner();
                        collection = t.next().expect("a collection").as_str();
                        key = pieces(t.next().expect("a key"), at);
                    }
                    Rule::setvar_op => {
                        op_kind = Some(match p.as_str() {
                            "=+" => SetVarOp::Add,
                            "=-" => SetVarOp::Subtract,
                            _ => SetVarOp::Set,
                        })
                    }
                    _ => op_value = pieces(p, at),
                }
            }
            ActionKind::SetVar { unset, collection, key, op: op_kind.map(|o| (o, op_value)) }
        }
        r => unreachable!("not an action: {r:?}"),
    };
    Action { kind, span }
}

#[cfg(test)]
mod tests {
    use super::{Position, Source};

    /// The offsets of the grammar's text map to those of the file as
    /// counting the bytes does, and the line and column of an offset are
    /// those counting the line feeds gives, on every input of up to 8 bytes
    /// over an ASCII letter, a line feed and two bytes above 0x7f.
    #[test]
    fn offsets_and_positions() {
        let alphabet = [b'a', b'\n', 0xe9, 0xff];
        for len in 0..=8u32 {
            for n in 0..alphabet.len().pow(len) {
                let file: Vec<u8> = (0..len).map(|i| alphabet[n / alphabet.len().pow(i) % alphabet.len()]).collect();
                let source = Source::new(&file);
                for at in 0..=file.len() {
                    // A byte above 0x7f is two bytes of the text.
                    let text = file[..at].iter().map(|&b| if b.is_ascii() { 1 } else { 2 }).sum::<usize>();
                    assert_eq!(source.file_offset(text), at, "{file:x?} at {text}");
                    let before = &file[..at];
                    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
                    let column = at - before.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1) + 1;
                    assert_eq!(source.position(at), Position { line, column }, "{file:x?} at {at}");
                }
            }
        }
    }
}
