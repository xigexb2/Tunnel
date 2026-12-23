//! The configuration of a rule set: the values set by the SecLang
//! directives.
//!
//! The parser's `Driver` and the [`Rules`](super::Rules) each hold a
//! [`RulesSetProperties`]; [`RulesSetProperties::merge`] merges
//! one into the other.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::actions::rule_action::RuleAction;
use crate::actions::transformation::Transformation;
use crate::audit_log::AuditLog;
use crate::debug_log::{DebugLog, Logger};
use crate::phases::NUMBER_OF_PHASES;
use crate::rules_set::exceptions::RulesExceptions;
use crate::utils::system::io_reason;
pub use modsecurity_body::xml::ParseXmlIntoArgs;
use modsecurity_operators::geo_lookup::GeoDb;

/// The number of a numeric directive (`SecRequestBodyLimit 131072`):
/// decimal digits that fit `T`.
pub fn parse_config_number<T: std::str::FromStr>(a: &str) -> Result<T, String> {
    if a.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()) {
        return Err("Invalid number format (not numeric)".to_string());
    }
    a.parse().map_err(|_| "Value is too big.".to_string())
}

/// A file mode (`SecUploadFileMode 0640`): octal digits that fit a `u32`.
pub fn parse_octal_mode(a: &str) -> Result<u32, String> {
    if a.is_empty() || a.bytes().any(|c| !(b'0'..=b'7').contains(&c)) {
        return Err("Invalid octal number".to_string());
    }
    u32::from_str_radix(a, 8).map_err(|_| "Value is too big.".to_string())
}

/// The content types of `SecResponseBodyMimeType`, in lower case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MimeTypes {
    /// `SecResponseBodyMimeTypesClear` came before these: they replace
    /// the list of a configuration this one is merged into, and are not
    /// added to it.
    pub cleared: bool,
    pub types: BTreeSet<String>,
}

/// The map of `SecUnicodeMapFile` (used by `t:urlDecodeUni`).
pub use modsecurity_transformations::UnicodeMap;

/// `SecUnicodeMapFile`: the code page and its map.
#[derive(Debug, Clone)]
pub struct ConfigUnicodeMap {
    pub code_page: u32,
    pub map: Arc<UnicodeMap>,
}

impl ConfigUnicodeMap {
    /// Loads the map of the code page `code_page` from the file `f`
    /// (`unicode.mapping`; [`UnicodeMap::parse`] reads it). A file that
    /// cannot be read or is empty is an error.
    pub fn load(f: &str, code_page: u32) -> Result<Self, String> {
        let fail = |reason: &str| format!("Failed to open the unicode map file from: {f}: {reason}");
        let text = std::fs::read(f).map_err(|e| fail(&io_reason(&e)))?;
        if text.is_empty() {
            return Err(fail("the file is empty"));
        }
        Ok(ConfigUnicodeMap { code_page, map: Arc::new(UnicodeMap::parse(&text, code_page)) })
    }
}

/// The state of the rule engine (`SecRuleEngine`, `ctl:ruleEngine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEngine {
    /// `Off`: rules are not evaluated.
    Disabled,
    /// `On`: rules are evaluated and their disruptive actions take effect.
    Enabled,
    /// `DetectionOnly`: rules are evaluated, but no disruptive action takes
    /// effect.
    DetectionOnly,
}

/// What to do with a request or response body over its limit
/// (`SecRequestBodyLimitAction`, `SecResponseBodyLimitAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimitAction {
    /// Keep and inspect the body up to the limit.
    ProcessPartial,
    /// Interrupt the transaction with a 403 when the rule engine is `On`.
    Reject,
}

/// What to do when `SecRemoteRules` cannot download its rules
/// (`SecRemoteRulesFailAction`): `Abort` refuses the configuration; `Warn`,
/// like no setting, goes on without those rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFailedRemoteRulesAction {
    Abort,
    Warn,
}

/// The name of a rule engine state as the logs print it (`None`: no
/// directive set it).
pub fn rule_engine_state_string(i: Option<RuleEngine>) -> &'static str {
    match i {
        Some(RuleEngine::Disabled) => "Disabled",
        Some(RuleEngine::Enabled) => "Enabled",
        Some(RuleEngine::DetectionOnly) => "DetectionOnly",
        None => "PropertyNotSet/DetectionOnly",
    }
}

/// `SecCollectionTimeout` when not set, in seconds.
const DEFAULT_COLLECTION_TIMEOUT: u32 = 3600;

/// The longest `SecCollectionTimeout`, in seconds: 30 days, as in
/// ModSecurity v2.
pub const MAX_COLLECTION_TIMEOUT: u32 = 2_592_000;

/// Default actions (`SecDefaultAction`) per phase; shared between the
/// driver and every rule set they are merged into.
pub type DefaultActions = [PhaseDefaults; NUMBER_OF_PHASES];

/// The `SecDefaultAction` of one phase.
#[derive(Debug, Clone, Default)]
pub struct PhaseDefaults {
    /// The transformations the rules of the phase run before their own
    /// (unless they have a `t:none`).
    pub transformations: Vec<Transformation>,
    /// The actions they run on a match; one of them is disruptive, and is
    /// what `block` does.
    pub actions: Vec<Arc<RuleAction>>,
}

impl PhaseDefaults {
    /// Whether the phase has no `SecDefaultAction`.
    pub fn is_empty(&self) -> bool {
        self.transformations.is_empty() && self.actions.is_empty()
    }
}

/// Declares [`Settings`]: its fields and, from the same list, the merge of
/// two of them, so that a setting cannot be added without being merged.
macro_rules! settings {
    ($($(#[$doc:meta])* $name:ident: $ty:ty,)*) => {
        /// The settings a configuration gives a single value to. Each is
        /// `None` until its directive sets it. When configurations are
        /// merged, the value already set wins ([`Settings::merge_unset`]);
        /// a later piece of one configuration replaces it
        /// ([`Settings::replace_set`]).
        #[derive(Default)]
        pub struct Settings {
            $($(#[$doc])* pub $name: Option<$ty>,)*
        }

        impl Settings {
            /// Takes from `from` the settings that are not set here.
            pub fn merge_unset(&mut self, from: &Settings) {
                $(if self.$name.is_none() {
                    self.$name.clone_from(&from.$name);
                })*
            }

            /// Takes from `later` the settings that it sets.
            pub fn replace_set(&mut self, later: &Settings) {
                $(if later.$name.is_some() {
                    self.$name.clone_from(&later.$name);
                })*
            }
        }
    };
}

settings! {
    /// `SecRuleEngine`.
    rule_engine: RuleEngine,
    /// `SecRequestBodyAccess`.
    request_body_access: bool,
    /// `SecResponseBodyAccess`.
    response_body_access: bool,
    /// `SecXmlExternalEntity`.
    xml_external_entity: bool,
    /// `SecParseXmlIntoArgs`.
    parse_xml_into_args: ParseXmlIntoArgs,
    /// `SecUploadKeepFiles`.
    upload_keep_files: bool,
    /// `SecTmpSaveUploadedFiles`.
    tmp_save_uploaded_files: bool,
    /// `SecArgumentsLimit`.
    arguments_limit: u32,
    /// `SecRequestBodyJsonDepthLimit`.
    request_body_json_depth_limit: u32,
    /// `SecRequestBodyLimit`.
    request_body_limit: u64,
    /// `SecRequestBodyNoFilesLimit`.
    request_body_no_files_limit: u64,
    /// `SecResponseBodyLimit`.
    response_body_limit: u64,
    /// `SecRequestBodyLimitAction`.
    request_body_limit_action: BodyLimitAction,
    /// `SecResponseBodyLimitAction`.
    response_body_limit_action: BodyLimitAction,
    /// `SecPcreMatchLimit`.
    pcre_match_limit: u32,
    /// `SecUploadFileLimit`.
    upload_file_limit: u32,
    /// `SecUploadFileMode` (octal).
    upload_file_mode: u32,
    /// `SecUploadDir`.
    upload_directory: String,
    /// `SecDataDir`: the directory of the file of the persistent
    /// collections (see `modsecurity_collections::use_data_dir`).
    data_directory: String,
    /// `SecArgumentSeparator`.
    argument_separator: String,
    /// `SecWebAppId`.
    web_app_id: String,
    /// `SecCollectionTimeout`, in seconds.
    collection_timeout: u32,
    /// `SecHttpBlKey`.
    httpbl_key: String,
    /// `SecGeoLookupDb`: shared with the rule sets this one is merged into.
    geo_db: Arc<GeoDb>,
    /// `SecAsnLookupDb`: the database of autonomous systems, shared like
    /// `geo_db`.
    asn_db: Arc<GeoDb>,
    /// `SecOpenApiSpec`: the document requests are validated against,
    /// shared like `geo_db`.
    openapi_spec: Arc<crate::openapi::OpenApiSpec>,
    /// `SecChallengeKey`: the keys of the challenge tokens, the first one
    /// signing; shared like `geo_db`.
    challenge_keys: Arc<crate::challenge::ChallengeKeys>,
    /// `SecChallengeLifetime`, in seconds.
    challenge_lifetime: u32,
    /// `SecChallengeDifficulty`, in leading zero bits.
    challenge_difficulty: u8,
}

pub struct RulesSetProperties {
    /// The single valued settings.
    pub settings: Settings,
    pub audit_log: AuditLog,
    pub debug_log: Logger,
    pub remote_rules_action_on_failed: Option<OnFailedRemoteRulesAction>,
    pub exceptions: RulesExceptions,
    pub components: Vec<String>,
    /// `SecResponseBodyMimeType` and `SecResponseBodyMimeTypesClear`, when
    /// one was given.
    pub response_body_mime_types: Option<MimeTypes>,
    pub default_actions: DefaultActions,
    /// `SecUnicodeMapFile`, when set.
    pub unicode_map: Option<ConfigUnicodeMap>,
}

impl Default for RulesSetProperties {
    fn default() -> Self {
        Self::with_logger(Logger::default())
    }
}

impl RulesSetProperties {
    pub fn new() -> Self {
        Self::default()
    }

    /// Empty properties that write the debug log to `debug_log`.
    pub fn with_debug_log(debug_log: Box<dyn DebugLog>) -> Self {
        Self::with_logger(Logger::custom(debug_log))
    }

    fn with_logger(debug_log: Logger) -> Self {
        RulesSetProperties {
            settings: Settings::default(),
            audit_log: AuditLog::new(),
            debug_log,
            // 远程规则下载失败时必须中止策略加载，避免规则集合被静默删减。
            // `Warn` 仍可由 SecRemoteRulesFailAction 显式选择。
            remote_rules_action_on_failed: Some(OnFailedRemoteRulesAction::Abort),
            exceptions: RulesExceptions::new(),
            components: Vec::new(),
            response_body_mime_types: None,
            default_actions: Default::default(),
            unicode_map: None,
        }
    }

    /// `SecWebAppId` (empty when not set).
    pub fn web_app_id(&self) -> &[u8] {
        self.settings.web_app_id.as_deref().unwrap_or_default().as_bytes()
    }

    /// `SecCollectionTimeout`: how long a record of a persistent collection
    /// is kept after its last write. An hour when not set, as in
    /// ModSecurity v2; `None` (`SecCollectionTimeout 0`) keeps it until
    /// its `expirevar` or `unset`.
    pub fn collection_timeout(&self) -> Option<Duration> {
        match self.settings.collection_timeout.unwrap_or(DEFAULT_COLLECTION_TIMEOUT) {
            0 => None,
            seconds => Some(Duration::from_secs(seconds.into())),
        }
    }

    /// Merges `from` into this configuration: the values set here win, lists
    /// (exceptions, components, ...) are appended. The default actions of a
    /// phase come from one configuration: this one when it has some for that
    /// phase, `from` otherwise. The audit log and the unicode map of `from`
    /// replace the ones here. A failure (audit log or debug log file) stops the
    /// merge of the remaining logging properties.
    pub fn merge(&mut self, from: &RulesSetProperties) -> Result<(), String> {
        self.settings.merge_unset(&from.settings);
        self.merge_lists_and_audit_log(from)?;
        self.debug_log.merge(&from.debug_log)
    }

    /// Takes what `later`, a later piece of this configuration, sets (a
    /// server loads a configuration in pieces: one `modsecurity_rules` or
    /// `modsecurity_rules_file` of an nginx context after the other). Its
    /// settings replace the ones here, as a later line of one file does;
    /// the rest is put together as [`RulesSetProperties::merge`] does.
    pub fn extend(&mut self, later: &RulesSetProperties) -> Result<(), String> {
        self.settings.replace_set(&later.settings);
        self.merge_lists_and_audit_log(later)?;
        self.debug_log.replace_set(&later.debug_log)
    }

    fn merge_lists_and_audit_log(&mut self, from: &RulesSetProperties) -> Result<(), String> {
        // The map of `from` replaces the one here.
        if from.unicode_map.is_some() {
            self.unicode_map.clone_from(&from.unicode_map);
        }
        self.exceptions.merge(&from.exceptions);
        self.components.extend(from.components.iter().cloned());

        if let Some(from) = &from.response_body_mime_types {
            let to = self.response_body_mime_types.get_or_insert_with(MimeTypes::default);
            if from.cleared {
                // `SecResponseBodyMimeTypesClear` emptied the list of `from`
                // where it was written: what `from` lists now came after
                // it, and replaces the list here.
                to.types.clone_from(&from.types);
            } else {
                to.types.extend(from.types.iter().cloned());
            }
        }

        // A phase's SecDefaultAction is one list with one disruptive action:
        // two lists put together would run both, and the disruptive action
        // of `from` would be the one `block` uses.
        for (to, from) in self.default_actions.iter_mut().zip(&from.default_actions) {
            if to.is_empty() {
                to.clone_from(from);
            }
        }

        self.audit_log.merge(&from.audit_log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_value_parse() {
        assert_eq!(parse_config_number::<u32>("10"), Ok(10));
        assert_eq!(parse_config_number::<u32>("99999999999").unwrap_err(), "Value is too big.");
        assert_eq!(parse_config_number::<u32>("x").unwrap_err(), "Invalid number format (not numeric)");
        assert_eq!(parse_config_number::<u64>("99999999999999999999999").unwrap_err(), "Value is too big.");
        for not_digits in ["", " 1", "-1", "+1", "1x"] {
            assert!(parse_config_number::<u64>(not_digits).is_err(), "{not_digits:?}");
        }
        assert_eq!(parse_octal_mode("0640"), Ok(0o640));
        assert_eq!(parse_octal_mode("000000000640"), Ok(0o640));
        assert_eq!(parse_octal_mode("08").unwrap_err(), "Invalid octal number");
        assert_eq!(parse_octal_mode("777777777777").unwrap_err(), "Value is too big.");
    }

    /// The file is read by `UnicodeMap::parse` (whose tests are the
    /// entries); one that cannot be read or is empty is an error.
    #[test]
    fn unicode_map_file() {
        let dir = std::env::temp_dir().join(format!("msrs-unicode-map-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("map.txt");
        let path = file.to_str().unwrap();
        std::fs::write(&file, "9999 (test)\n0041:42\n").unwrap();
        let map = ConfigUnicodeMap::load(path, 9999).unwrap();
        assert_eq!((map.code_page, map.map.get(0x41)), (9999, Some(0x42)));
        std::fs::write(&file, "").unwrap();
        let error = |reason: &str| format!("Failed to open the unicode map file from: {path}: {reason}");
        assert_eq!(ConfigUnicodeMap::load(path, 9999).unwrap_err(), error("the file is empty"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(ConfigUnicodeMap::load(path, 9999).unwrap_err(), error("No such file or directory"));
    }

    #[test]
    fn merge_keeps_values_set_in_to() {
        let mut from = RulesSetProperties::new();
        let mut to = RulesSetProperties::new();
        from.settings.rule_engine = Some(RuleEngine::Enabled);
        from.settings.request_body_limit = Some(10);
        from.settings.web_app_id = Some("a".into());
        to.settings.request_body_limit = Some(20);
        to.merge(&from).unwrap();
        assert_eq!(to.settings.rule_engine, Some(RuleEngine::Enabled));
        assert_eq!(to.settings.request_body_limit, Some(20));
        assert_eq!(to.web_app_id(), b"a");
        assert_eq!(RulesSetProperties::new().web_app_id(), b"");

        // `SecCollectionTimeout`: an hour when no configuration sets it,
        // and 0 is no timeout.
        let hours = |n: u64| Some(Duration::from_secs(3600 * n));
        assert_eq!(to.collection_timeout(), hours(1));
        from.settings.collection_timeout = Some(7200);
        to.merge(&from).unwrap();
        assert_eq!(to.collection_timeout(), hours(2));
        from.settings.collection_timeout = Some(0);
        assert_eq!(from.collection_timeout(), None);

        // Every setting is merged (they are declared once, with the merge).
        let mut all = Settings::default();
        all.merge_unset(&from.settings);
        assert_eq!(all.rule_engine, Some(RuleEngine::Enabled));
        assert_eq!(all.request_body_limit, Some(10));
        // `SecRemoteRulesFailAction` is not one of them: it is not merged,
        // and the value of `to` stays.
        let mut from = RulesSetProperties::new();
        from.remote_rules_action_on_failed = Some(OnFailedRemoteRulesAction::Warn);
        let mut to = RulesSetProperties::new();
        to.merge(&from).unwrap();
        assert_eq!(to.remote_rules_action_on_failed, Some(OnFailedRemoteRulesAction::Abort));
    }

    #[test]
    fn c_display_values() {
        // The texts printed in the logs.
        assert_eq!(rule_engine_state_string(None), "PropertyNotSet/DetectionOnly");
        assert_eq!(ParseXmlIntoArgs::On.name(), "True");
    }
}
