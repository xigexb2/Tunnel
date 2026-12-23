//! The setting directives: every directive that is a keyword and a value
//! (`SecRuleEngine On`, `SecAuditLog /var/log/audit.log`, `Include
//! rules/*.conf`).
//!
//! How the value of each is written is the syntax crate's
//! (`modsecurity-seclang`, its `setting` module), which reads it into the
//! syntax tree; [`effect`] has what each directive does with it.

use crate::audit_log::{AuditLogFormat, AuditLogStatus, AuditLogType, Parts, encryption};
use crate::parser::build::{Builder, load_with};
use crate::parser::driver::{FileError, INCLUDES_ITSELF, Res, download_rules};
use crate::parser::syntax::{self, Refused, SettingValue};
use crate::rules_set::properties::{
    BodyLimitAction, ConfigUnicodeMap, MAX_COLLECTION_TIMEOUT, MimeTypes, OnFailedRemoteRulesAction, ParseXmlIntoArgs,
    RuleEngine, RulesSetProperties, parse_config_number, parse_octal_mode,
};
use crate::utils::string::parse_digits;
use crate::utils::system::{expand_env, find_resource, io_reason};
use modsecurity_operators::geo_lookup;
use std::path::Path;

/// The value of a setting directive, as its effect gets it.
pub(super) struct Given {
    /// The value; for a choice of words, the word chosen.
    pub(super) text: String,
}

impl Given {
    /// Whether the word chosen is `word`.
    fn is(&self, word: &str) -> bool {
        self.text.eq_ignore_ascii_case(word)
    }
}

type Apply = Box<dyn Fn(&mut Builder<'_, '_>, &Given) -> Res<()>>;

/// What a directive does with its value.
enum Effect {
    Apply(Apply),
    /// Accepted and ignored (`SecTmpDir`, `SecStatusEngine`, ...).
    Ignored,
    /// Rejected with this message (once its value is well formed).
    Unsupported(&'static str),
}

/// A directive with a value (or a word).
fn value(apply: impl Fn(&mut Builder<'_, '_>, &Given) -> Res<()> + 'static) -> Option<Effect> {
    Some(Effect::Apply(Box::new(apply)))
}

/// A choice of words, each with the value it stands for: `set` stores the
/// value of the word given. The words are those of the directive's form.
fn choice<T: Copy + 'static>(
    choices: &'static [(&'static str, T)],
    set: fn(&mut RulesSetProperties, T),
) -> Option<Effect> {
    value(move |b: &mut Builder<'_, '_>, v: &Given| {
        let (_, value) = choices.iter().find(|(w, _)| v.is(w)).expect("the word given is one of the choices");
        set(&mut b.driver.rules.properties, *value);
        Ok(())
    })
}

/// `On` or `Off`.
fn on_off(set: fn(&mut RulesSetProperties, bool)) -> Option<Effect> {
    choice(&[("On", true), ("Off", false)], set)
}

/// A switch that can only be off: `On` is refused with `message`.
fn only_off(message: &'static str) -> Option<Effect> {
    value(move |b, v| if v.is("on") { b.fail(message) } else { Ok(()) })
}

/// A value whose text `set` stores.
fn text(set: fn(&mut RulesSetProperties, String)) -> Option<Effect> {
    value(move |b, v| {
        set(&mut b.driver.rules.properties, v.text.clone());
        Ok(())
    })
}

/// A number, at most the largest `T`; `name` is the directive's name in the
/// error message.
fn limit<T: std::str::FromStr + 'static>(name: &'static str, set: fn(&mut RulesSetProperties, T)) -> Option<Effect> {
    value(move |b, v| match parse_config_number(&v.text) {
        Ok(n) => {
            set(&mut b.driver.rules.properties, n);
            Ok(())
        }
        Err(e) => b.fail(&format!("Failed to parse {}: {}", name, e)),
    })
}

/// An octal file mode; `name` is the directive's name in the error message.
fn mode(name: &'static str, set: fn(&mut RulesSetProperties, u32)) -> Option<Effect> {
    value(move |b, v| match parse_octal_mode(&v.text) {
        Ok(mode) => {
            set(&mut b.driver.rules.properties, mode);
            Ok(())
        }
        Err(e) => b.fail(&format!("Failed to parse {}: {}", name, e)),
    })
}

fn ignored() -> Option<Effect> {
    Some(Effect::Ignored)
}

fn unsupported(message: &'static str) -> Option<Effect> {
    Some(Effect::Unsupported(message))
}

const BODY_LIMIT_ACTIONS: &[(&str, BodyLimitAction)] =
    &[("ProcessPartial", BodyLimitAction::ProcessPartial), ("Reject", BodyLimitAction::Reject)];

/// What the directive `keyword` (in any case) does: one entry per directive
/// of the syntax crate's `setting::SETTINGS`.
fn effect(keyword: &str) -> Option<Effect> {
    match keyword.to_ascii_lowercase().as_str() {
        // --- Audit log ---------------------------------------------------
        "secauditengine" => choice(
            &[("RelevantOnly", AuditLogStatus::RelevantOnly), ("Off", AuditLogStatus::Off), ("On", AuditLogStatus::On)],
            |p, s| p.audit_log.set_status(s),
        ),
        "secauditlog" => text(|p, path| p.audit_log.set_log(&path)),
        "secauditlog2" => text(|p, path| p.audit_log.set_log2(&path)),
        "secauditlogencryptedparts" => value(|b, v| {
            // A and Z say which entry it is.
            if Parts::from_letters(&v.text).intersects(Parts::A | Parts::Z) {
                return b.fail("SecAuditLogEncryptedParts: parts A and Z cannot be encrypted.");
            }
            b.driver.rules.properties.audit_log.set_encrypted_parts(&v.text);
            Ok(())
        }),
        "secauditlogencryptionkey" => value(|b, v| b.audit_log_encryption_key(&v.text)),
        "secauditlogencryptioncipher" => match encryption::UNAVAILABLE {
            None => choice(&encryption::Cipher::ALL, |p, c| p.audit_log.set_encryption_cipher(c)),
            Some(error) => value(move |b, _| b.fail(error)),
        },
        "secauditlogdirmode" => mode("SecAuditLogDirMode", |p, m| p.audit_log.set_storage_dir_mode(m)),
        "secauditlogfilemode" => mode("SecAuditLogFileMode", |p, m| p.audit_log.set_file_mode(m)),
        "secauditlogformat" => choice(&[("JSON", AuditLogFormat::Json), ("Native", AuditLogFormat::Native)], |p, f| {
            p.audit_log.set_format(f)
        }),
        "secauditlogparts" => text(|p, parts| p.audit_log.set_parts(&parts)),
        "secauditlogprefix" => text(|p, prefix| p.audit_log.set_prefix(&prefix)),
        "secauditlogrelevantstatus" => value(|b, v| {
            let set = b.driver.rules.properties.audit_log.set_relevant_status(&v.text);
            set.or_else(|error| b.fail(&error))
        }),
        "secauditlogstoragedir" => text(|p, dir| p.audit_log.set_storage_dir(&dir)),
        "secauditlogtype" => choice(
            &[
                ("Serial", AuditLogType::Serial),
                ("Parallel", AuditLogType::Parallel),
                ("Concurrent", AuditLogType::Parallel),
                ("https", AuditLogType::Https),
            ],
            |p, t| p.audit_log.set_type(t),
        ),

        // --- Debug log ---------------------------------------------------
        "secdebuglog" => value(|b, v| match b.driver.rules.properties.debug_log.set_file(&v.text) {
            Ok(()) => Ok(()),
            Err(error) => b.fail(&format!("Failed to start DebugLog: {}", error)),
        }),
        "secdebugloglevel" => value(|b, v| {
            // A number too large for a level asks for everything.
            b.driver.rules.properties.debug_log.set_level(parse_digits(&v.text).unwrap_or(u8::MAX));
            Ok(())
        }),

        // --- The engine and what it inspects -------------------------------
        "secruleengine" => choice(
            &[("Off", RuleEngine::Disabled), ("On", RuleEngine::Enabled), ("DetectionOnly", RuleEngine::DetectionOnly)],
            |p, e| p.settings.rule_engine = Some(e),
        ),
        "secrequestbodyaccess" => on_off(|p, on| p.settings.request_body_access = Some(on)),
        "secresponsebodyaccess" => on_off(|p, on| p.settings.response_body_access = Some(on)),
        "secresponsebodymimetype" => value(|b, v| {
            let tokens: std::collections::BTreeSet<&str> = v.text.split_ascii_whitespace().collect();
            let listed = b.driver.rules.properties.response_body_mime_types.get_or_insert_with(Default::default);
            listed.types.extend(tokens.into_iter().map(str::to_ascii_lowercase));
            Ok(())
        }),
        "secresponsebodymimetypesclear" => value(|b, _| {
            b.driver.rules.properties.response_body_mime_types =
                Some(MimeTypes { cleared: true, ..Default::default() });
            Ok(())
        }),
        "secxmlexternalentity" => on_off(|p, on| p.settings.xml_external_entity = Some(on)),
        "secparsexmlintoargs" => choice(
            &[("OnlyArgs", ParseXmlIntoArgs::OnlyArgs), ("Off", ParseXmlIntoArgs::Off), ("On", ParseXmlIntoArgs::On)],
            |p, x| p.settings.parse_xml_into_args = Some(x),
        ),
        "secargumentseparator" => value(|b, v| {
            if v.text.len() != 1 {
                return b.fail("Argument separator should be set to a single character.");
            }
            b.driver.rules.properties.settings.argument_separator = Some(v.text.clone());
            Ok(())
        }),
        "seccookieformat" => value(|b, v| {
            if parse_digits(&v.text) == Some(1u32) { b.fail("SecCookieFormat 1 is not yet supported.") } else { Ok(()) }
        }),
        "secunicodemapfile" => value(|b, v| b.unicode_map_file(&v.text)),
        "secgeolookupdb" => value(|b, v| b.geo_lookup_db(&v.text)),
        "secasnlookupdb" => value(|b, v| b.asn_lookup_db(&v.text)),
        "secopenapispec" => value(|b, v| b.openapi_spec(&v.text)),
        "secchallengekey" => value(|b, v| b.challenge_key(&v.text)),
        "secchallengelifetime" => value(|b, v| match parse_config_number::<u32>(&v.text) {
            Ok(seconds) if seconds > 0 => {
                b.driver.rules.properties.settings.challenge_lifetime = Some(seconds);
                Ok(())
            }
            _ => b.fail(&format!("Invalid value for SecChallengeLifetime: {} (seconds, more than 0)", v.text)),
        }),
        "secchallengedifficulty" => value(|b, v| match parse_config_number::<u8>(&v.text) {
            Ok(bits) if bits <= crate::challenge::MAX_DIFFICULTY => {
                b.driver.rules.properties.settings.challenge_difficulty = Some(bits);
                Ok(())
            }
            _ => b.fail(&format!(
                "Invalid value for SecChallengeDifficulty: {} (leading zero bits, 0 to {})",
                v.text,
                crate::challenge::MAX_DIFFICULTY
            )),
        }),
        "sechttpblkey" => text(|p, key| p.settings.httpbl_key = Some(key)),
        "seccollectiontimeout" => value(|b, v| match parse_config_number(&v.text) {
            Ok(seconds) if seconds <= MAX_COLLECTION_TIMEOUT => {
                b.driver.rules.properties.settings.collection_timeout = Some(seconds);
                Ok(())
            }
            _ => b.fail(&format!(
                "Invalid value for SecCollectionTimeout: {} (0, for no timeout, to {MAX_COLLECTION_TIMEOUT} seconds)",
                v.text
            )),
        }),
        "secwebappid" => text(|p, id| p.settings.web_app_id = Some(id)),
        "seccomponentsignature" => text(|p, signature| p.components.push(signature)),

        // --- Limits ------------------------------------------------------
        "secargumentslimit" => limit("SecArgumentsLimit", |p, n| p.settings.arguments_limit = Some(n)),
        "secrequestbodyjsondepthlimit" => {
            limit("SecRequestBodyJsonDepthLimit", |p, n| p.settings.request_body_json_depth_limit = Some(n))
        }
        "secrequestbodylimit" => limit("SecRequestBodyLimit", |p, n| p.settings.request_body_limit = Some(n)),
        "secrequestbodynofileslimit" => {
            limit("SecRequestBodyNoFilesLimit", |p, n| p.settings.request_body_no_files_limit = Some(n))
        }
        "secresponsebodylimit" => limit("SecResponseBodyLimit", |p, n| p.settings.response_body_limit = Some(n)),
        "secpcrematchlimit" => limit("SecPcreMatchLimit", |p, n| p.settings.pcre_match_limit = Some(n)),
        "secrequestbodylimitaction" => {
            choice(BODY_LIMIT_ACTIONS, |p, a| p.settings.request_body_limit_action = Some(a))
        }
        "secresponsebodylimitaction" => {
            choice(BODY_LIMIT_ACTIONS, |p, a| p.settings.response_body_limit_action = Some(a))
        }

        // --- Uploads -----------------------------------------------------
        "secuploaddir" => text(|p, dir| p.settings.upload_directory = Some(dir)),
        "secuploadfilelimit" => limit("SecUploadFileLimit", |p, n| p.settings.upload_file_limit = Some(n)),
        "secuploadfilemode" => mode("SecUploadFileMode", |p, m| p.settings.upload_file_mode = Some(m)),
        "secuploadkeepfiles" => value(|b, v| {
            if v.is("relevantonly") {
                return b
                    .fail("SecUploadKeepFiles RelevantOnly is not currently supported. Accepted values are On or Off");
            }
            b.driver.rules.properties.settings.upload_keep_files = Some(v.is("on"));
            Ok(())
        }),
        "sectmpsaveuploadedfiles" => on_off(|p, on| p.settings.tmp_save_uploaded_files = Some(on)),

        // --- Rules -------------------------------------------------------
        "secmarker" => value(|b, v| {
            let file = b.file_name();
            b.driver.add_sec_marker(&v.text, &file, b.line);
            Ok(())
        }),
        "secruleremovebyid" => value(|b, v| match b.driver.rules.properties.exceptions.remove_by_id(&v.text) {
            Ok(()) => Ok(()),
            Err(error) => b.fail(&format!("SecRuleRemoveById: failed to load:{}. {}", v.text, error)),
        }),
        "secruleremovebymsg" => text(|p, msg| p.exceptions.remove_by_msg(&msg)),
        "secremovescorebyid" => value(|b, v| match b.driver.rules.properties.exceptions.remove_score_by_id(&v.text) {
            Ok(()) => Ok(()),
            Err(error) => b.fail(&format!("SecRemoveScoreById: failed to load:{}. {}", v.text, error)),
        }),
        "secremovescorebytag" => text(|p, tag| p.exceptions.remove_score_by_tag(&tag)),
        "secruleremovebytag" => text(|p, tag| p.exceptions.remove_by_tag(&tag)),
        "include" => value(|b, v| b.include(&v.text)),
        "secremoterules" => value(|b, v| b.remote_rules(&v.text)),
        "secremoterulesfailaction" => {
            choice(&[("Abort", OnFailedRemoteRulesAction::Abort), ("Warn", OnFailedRemoteRulesAction::Warn)], |p, a| {
                p.remote_rules_action_on_failed = Some(a)
            })
        }

        "secdatadir" => text(|p, dir| p.settings.data_directory = Some(dir)),

        // --- Accepted without effect -------------------------------------
        // (`SecPcreMatchLimitRecursion` so that modsecurity.conf-recommended
        // loads.)
        "secpcrematchlimitrecursion" => ignored(),
        "sectmpdir" => ignored(),
        "secstatusengine" => ignored(),

        // --- Switches that can only be off -------------------------------
        "secconnengine" => only_off("SecConnEngine is not yet supported."),
        "seccontentinjection" => only_off("SecContentInjection is not yet supported."),
        "secdisablebackendcompression" => only_off("SecDisableBackendCompression is not supported."),
        "sechashengine" => only_off("SecHashEngine is not yet supported."),
        "secinterceptonerror" => only_off("SecInterceptOnError is not yet supported."),
        "secruleinheritance" => only_off("SecRuleInheritance is not yet supported."),

        // --- Not supported -----------------------------------------------
        "seccachetransformations" => unsupported("SecCacheTransformations is not supported."),
        "secchrootdir" => unsupported("SecChrootDir is not supported."),
        "secconnreadstatelimit" => unsupported("SecConnReadStateLimit is not yet supported."),
        "secconnwritestatelimit" => unsupported("SecConnWriteStateLimit is not yet supported."),
        "seccookiev0separator" => unsupported("SecCookieV0Separator is not yet supported."),
        "secgsblookupdb" => unsupported("SecGsbLookupDb is not supported."),
        "secguardianlog" => unsupported("SecGuardianLog is not supported."),
        "sechashkey" => unsupported("SecHashKey is not yet supported."),
        "sechashmethodpm" => unsupported("SecHashMethodPm is not yet supported."),
        "sechashmethodrx" => unsupported("SecHashMethodRx is not yet supported."),
        "sechashparam" => unsupported("SecHashParam is not yet supported."),
        "secrequestbodyinmemorylimit" => unsupported(
            "As of ModSecurity version 3.0, SecRequestBodyInMemoryLimit is no longer supported. Instead, you can use your web server configurations to control those values. ModSecurity will follow the web server decision.",
        ),
        "secruleperftime" => unsupported("SecRulePerfTime is not yet supported."),
        "secsensorid" => unsupported("SecSensorId is not yet supported."),
        "secserversignature" => unsupported("SecServerSignature is not supported."),
        "secstreaminbodyinspection" => unsupported("SecStreamInBodyInspection is not supported."),
        "secstreamoutbodyinspection" => unsupported("SecStreamOutBodyInspection is not supported."),
        _ => None,
    }
}

impl Builder<'_, '_> {
    /// Applies the directive `keyword`, whose `value` the syntax crate read
    /// from the `rest` of its line.
    pub(super) fn setting(
        &mut self,
        keyword: &str,
        rest: syntax::Text<'_>,
        value: Result<SettingValue<'_>, Refused<'_>>,
    ) -> Res<()> {
        let unknown = format!("Invalid input: {}{}", keyword, rest.to_string_lossy());
        let given = match value {
            Ok(SettingValue::Text { text, .. }) => Given { text: text.to_string_lossy().into_owned() },
            Ok(SettingValue::Word(word)) => Given { text: word.to_string() },
            Err(Refused::Unknown) => return self.fail(&unknown),
            Err(Refused::NotAValue(text)) => {
                return self.fail(&format!("Invalid value for {}: {}", keyword, text.to_string_lossy()));
            }
            Err(Refused::Trailing(text)) => {
                return self.fail(&format!("Invalid input: {}", text.to_string_lossy()));
            }
        };
        // Every directive of the syntax crate's table has an effect (the
        // tests check it).
        match self.apply_setting(keyword, &given) {
            Some(applied) => applied,
            None => self.fail(&unknown),
        }
    }

    /// Applies the setting directive `keyword` with its value; `None`
    /// when it is not one.
    pub(super) fn apply_setting(&mut self, keyword: &str, given: &Given) -> Option<Res<()>> {
        Some(match effect(keyword)? {
            Effect::Apply(apply) => apply(self, given),
            Effect::Ignored => Ok(()),
            Effect::Unsupported(message) => self.fail(message),
        })
    }

    /// `SecGeoLookupDb <file>`
    fn geo_lookup_db(&mut self, v: &str) -> Res<()> {
        if let Some(error) = geo_lookup::UNAVAILABLE {
            return self.fail(error);
        }
        let lookup = find_resource(v, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail(&format!("Failed to load locate the GeoDB file from: {} {}", v, lookup.looked_at));
        };
        match geo_lookup::GeoDb::open(&file) {
            Ok(db) => self.driver.rules.properties.settings.geo_db = Some(std::sync::Arc::new(db)),
            // A database opened before stays in use.
            Err(_) if self.driver.rules.properties.settings.geo_db.is_some() => {}
            Err(err) => return self.fail(&format!("Failed to load the GeoDB from: {}. {}", file, err)),
        }
        Ok(())
    }

    /// `SecAsnLookupDb <file>`: a MaxMind database of autonomous systems
    /// (GeoLite2-ASN, GeoIP2-ISP or one in their format), which
    /// `@geoLookup` reads besides the one of `SecGeoLookupDb`. Unlike
    /// `SecGeoLookupDb`, a file that does not open is an error even when
    /// another one was opened before.
    fn asn_lookup_db(&mut self, v: &str) -> Res<()> {
        if let Some(error) = geo_lookup::UNAVAILABLE {
            return self.fail(error);
        }
        let lookup = find_resource(v, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail_to_open(v, &lookup.looked_at);
        };
        match geo_lookup::GeoDb::open(&file) {
            Ok(db) => {
                self.driver.rules.properties.settings.asn_db = Some(std::sync::Arc::new(db));
                Ok(())
            }
            Err(err) => self.fail(&format!("Failed to load the ASN database from: {}. {}", file, err)),
        }
    }

    /// `SecOpenApiSpec <file>`: the OpenAPI document (YAML, or JSON for a
    /// `.json` file) the requests are validated against, compiled now.
    fn openapi_spec(&mut self, v: &str) -> Res<()> {
        if let Some(error) = crate::openapi::UNAVAILABLE {
            return self.fail(error);
        }
        let lookup = find_resource(v, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail_to_open(v, &lookup.looked_at);
        };
        match crate::openapi::OpenApiSpec::load(&file) {
            Ok(spec) => {
                self.driver.rules.properties.settings.openapi_spec = Some(std::sync::Arc::new(spec));
                Ok(())
            }
            Err(error) => self.fail(&format!("Failed to load the OpenAPI document {file}: {error}")),
        }
    }

    /// `SecChallengeKey <file>`: a key of the challenge tokens. The first
    /// one given signs; each one given verifies, so that a key can be
    /// replaced without failing the tokens it signed.
    fn challenge_key(&mut self, v: &str) -> Res<()> {
        let lookup = find_resource(v, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail_to_open(v, &lookup.looked_at);
        };
        match crate::challenge::read_key(&file) {
            Ok(key) => {
                let settings = &mut self.driver.rules.properties.settings;
                let keys = crate::challenge::ChallengeKeys::with(settings.challenge_keys.as_deref(), key);
                settings.challenge_keys = Some(std::sync::Arc::new(keys));
                Ok(())
            }
            Err(error) => self.fail(&error),
        }
    }

    /// `SecAuditLogEncryptionKey <file>`: the public key (PEM) the
    /// encrypted parts of the audit log are encrypted to.
    fn audit_log_encryption_key(&mut self, v: &str) -> Res<()> {
        if let Some(error) = encryption::UNAVAILABLE {
            return self.fail(error);
        }
        let lookup = find_resource(v, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail_to_open(v, &lookup.looked_at);
        };
        let key = std::fs::read(&file).map_err(|e| e.to_string()).and_then(|pem| encryption::PublicKey::from_pem(&pem));
        match key {
            Ok(key) => {
                self.driver.rules.properties.audit_log.set_encryption_key(key);
                Ok(())
            }
            Err(error) => self.fail(&format!("Failed to load the audit log encryption key {file}: {error}")),
        }
    }

    /// `SecUnicodeMapFile <file> <code page>`: the code page is the last
    /// word, and the spaces before it are not part of the file name.
    fn unicode_map_file(&mut self, v: &str) -> Res<()> {
        let Some((f, last)) = v.trim_end_matches(' ').rsplit_once(' ') else {
            return self.fail(&format!("Failed to process unicode map, missing parameter: {} ", v));
        };
        let f = f.trim_end_matches(' ');
        let Some(num) = parse_digits(last) else {
            return self
                .fail(&format!("Failed to process unicode map, last parameter is expected to be a number: {} ", last));
        };
        let lookup = find_resource(f, &self.file_name());
        let Some(file) = lookup.path else {
            return self.fail(&format!("Failed to locate the unicode map file from: {} {}", f, lookup.looked_at));
        };
        match ConfigUnicodeMap::load(&file, num) {
            Ok(map) => {
                self.driver.rules.properties.unicode_map = Some(map);
                Ok(())
            }
            Err(error) => self.fail(&error),
        }
    }

    /// `Include <path>`: loads each file the (glob) path names, in place.
    fn include(&mut self, file: &str) -> Res<()> {
        let current = self.file_name();
        let lookup = find_resource(file, &current);
        let Some(fi) = lookup.path else {
            return self.fail_to_open(file, &lookup.looked_at);
        };
        // A name that is a file as it is written is that file, whatever a
        // shell would make of it (a space splits it, a parenthesis is an
        // error); any other is expanded (`*.conf`, `$DIR/rules.conf`).
        let files = if Path::new(&fi).is_file() { vec![fi] } else { expand_env(&fi) };
        if files.is_empty() {
            return self.fail_to_open(file, &lookup.looked_at);
        }
        for f in files {
            match self.driver.load_file(Path::new(&f)) {
                Ok(()) => {}
                Err(FileError::Unreadable(e)) => return self.fail_to_open(&f, &io_reason(&e)),
                Err(FileError::IncludesItself) => return self.fail(&format!("{f}: {INCLUDES_ITSELF}")),
                Err(FileError::Refused(failed)) => return Err(failed),
            }
        }
        Ok(())
    }

    /// `SecRemoteRules <key> <url>`: downloads the rules and loads them.
    fn remote_rules(&mut self, v: &str) -> Res<()> {
        let Some((key, url)) = v.split_once(' ') else {
            return self.fail("SecRemoteRules demands a key and a URI");
        };
        let rules = match download_rules(key, url) {
            Ok(rules) => rules,
            Err(error) => match self.driver.rules.properties.remote_rules_action_on_failed {
                Some(OnFailedRemoteRulesAction::Abort) => return self.fail(&error),
                // Known limitation: the failed download is not reported in
                // the server log.
                _ => return Ok(()),
            },
        };
        let idx = self.driver.add_filename(url.to_string());
        load_with(self.driver, &rules, idx, true)
    }
}

/// The syntax crate's table of setting directives, and the effects here.
#[cfg(test)]
mod table_tests {
    use super::effect;
    use crate::audit_log::Parts;
    use crate::parser::driver::Driver;
    use crate::parser::syntax::setting::{Form, SETTINGS};
    use crate::parser::syntax::{Directive, Source, statements};

    /// Every directive of the table has an effect, and the effect of a
    /// directive with a choice of words knows each of them (`choice`
    /// panics on a word it does not know).
    #[test]
    fn every_setting_has_an_effect() {
        for (keyword, form) in SETTINGS {
            assert!(effect(keyword).is_some(), "{keyword}");
            if let Form::Words(words) = form {
                for word in *words {
                    let _ = Driver::new().parse(&format!("{keyword} {word}\n"), "t");
                }
            }
        }
    }

    /// The letters `SecAuditLogParts` takes are those of `Parts` (which
    /// `ctl:auditLogParts` takes).
    #[test]
    fn the_letters_of_audit_log_parts() {
        for c in 0..=u8::MAX {
            let line = [&b"SecAuditLogParts "[..], &[c], b"\n"].concat();
            let source = Source::new(&line);
            let accepted = match statements(&source).next() {
                Some(Ok(s)) => matches!(s.directive, Directive::Setting { value: Ok(_), .. }),
                _ => false,
            };
            assert_eq!(accepted, Parts::is_letter(c), "{c:#04x}");
        }
    }
}

/// `SecUnicodeMapFile`: the code page is a decimal integer.
#[cfg(test)]
mod unicode_map_tests {
    use crate::rules_set::RulesBuilder;

    #[test]
    fn code_page() {
        let load = |code_page: &str| {
            let mut rules = RulesBuilder::new();
            let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../unicode.mapping");
            rules
                .load(&format!("SecUnicodeMapFile {file} {code_page}\n"))
                .map(|_| rules.properties.unicode_map.as_ref().unwrap().code_page)
        };
        assert_eq!(load("20127").ok(), Some(20127));
        // Spaces between the file and the code page are not part of the
        // file name; before, `a.map  20127` looked for `a.map `.
        assert_eq!(load(" 20127").ok(), Some(20127));
        assert_eq!(load("   20127").ok(), Some(20127));
        // C++ reads the longest floating point prefix of each of these.
        for code_page in ["20127x", "20127.0", "2.0127e4", "+20127", "-1", "0x4e9f", "4294967296"] {
            assert!(load(code_page).is_err(), "{code_page}");
        }
    }
}

/// `SecGeoLookupDb`: which rule set has which database.
#[cfg(all(test, feature = "maxmind"))]
mod geo_lookup_db_tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::{Rules, RulesBuilder};
    use crate::transaction::Transaction;

    fn db() -> String {
        format!("{}/../../test/test-cases/data/GeoIP2-City-Test.mmdb", env!("CARGO_MANIFEST_DIR"))
    }

    /// `REMOTE_ADDR` 200.249.12.31 (Brazil in the test database) matched
    /// against `@geoLookup`.
    const RULE: &str = "SecRuleEngine On\nSecRule REMOTE_ADDR \"@geoLookup\" \"id:1,phase:1,deny,status:403\"\n";

    fn denied(rules: &Rules) -> bool {
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_connection("200.249.12.31", 12345, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().is_some_and(|it| it.status == 403)
    }

    #[test]
    fn each_rule_set_has_its_own_database() {
        let mut with_db = RulesBuilder::new();
        with_db.load(&format!("SecGeoLookupDb {}\n{}", db(), RULE)).unwrap();
        assert!(with_db.properties.settings.geo_db.is_some());
        let with_db = with_db.build();
        assert!(denied(&with_db));

        // C++ would use the database another rule set loaded.
        let mut without_db = RulesBuilder::new();
        without_db.load(RULE).unwrap();
        assert!(without_db.properties.settings.geo_db.is_none());
        let without_db = without_db.build();
        assert!(!denied(&without_db));

        // Merged rule sets inherit it (nginx locations from their parents).
        let mut parent = RulesBuilder::new();
        parent.load(&format!("SecGeoLookupDb {}\n", db())).unwrap();
        let mut child = RulesBuilder::new();
        child.load(RULE).unwrap();
        let parent = parent.build();
        child.merge(&parent).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            child.properties.settings.geo_db.as_ref().unwrap(),
            parent.properties.settings.geo_db.as_ref().unwrap()
        ));
        let child = child.build();
        assert!(denied(&child));
    }

    #[test]
    fn a_failed_database_after_one_that_opened() {
        // A file that is not a database.
        let bad = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
        // The database that opened stays in use.
        let mut rules = RulesBuilder::new();
        let conf = format!("SecGeoLookupDb {}\nSecGeoLookupDb {}\n{}", db(), bad, RULE);
        rules.load(&conf).unwrap();
        let rules = rules.build();
        assert!(denied(&rules));

        // Alone, it is an error.
        let mut rules = RulesBuilder::new();
        let err = rules.load(&format!("SecGeoLookupDb {}\n", bad)).unwrap_err();
        assert!(err.message().contains(&format!("Failed to load the GeoDB from: {}. Can't open: ", bad)), "{err}");
    }
}

/// `SecAsnLookupDb`: a database of autonomous systems for `@geoLookup`,
/// alone or with the one of `SecGeoLookupDb`.
#[cfg(all(test, feature = "maxmind"))]
mod asn_lookup_db_tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::{Rules, RulesBuilder};
    use crate::transaction::Transaction;

    fn data(file: &str) -> String {
        format!("{}/../../test/test-cases/data/{file}", env!("CARGO_MANIFEST_DIR"))
    }

    /// The `GEO` entries copied to TX, as a configuration gives them to
    /// nginx (`$modsecurity_tx_asn`).
    const RULES: &str = "SecRuleEngine On\n\
        SecRule REMOTE_ADDR \"@geoLookup\" \"id:1,phase:1,pass,nolog,\
        setvar:tx.asn=%{GEO.ASN},setvar:tx.asn_org=%{GEO.ASN_ORG},setvar:tx.country=%{GEO.COUNTRY_CODE},\
        setvar:tx.matched=1\"\n";

    /// TX:matched, TX:asn, TX:asn_org and TX:country after a request from
    /// `address`.
    fn lookup(rules: &Rules, address: &str) -> [Option<String>; 4] {
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_connection(address, 12345, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        ["matched", "asn", "asn_org", "country"]
            .map(|key| t.tx_var(key.as_bytes()).map(|v| String::from_utf8(v.to_vec()).unwrap()))
    }

    /// The TX values of a rule that matched (a missing `GEO` entry gives an
    /// empty value).
    fn some(values: [&str; 4]) -> [Option<String>; 4] {
        values.map(|v| Some(v.to_string()))
    }

    #[test]
    fn the_asn_database_alone() {
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecAsnLookupDb {}\n{RULES}", data("GeoLite2-ASN-Test.mmdb"))).unwrap();
        let rules = rules.build();
        assert_eq!(lookup(&rules, "1.0.0.1"), some(["1", "15169", "Google Inc.", ""]));
        assert_eq!(lookup(&rules, "2001:1700::1"), some(["1", "6730", "Sunrise Communications AG", ""]));
        // An entry with a number and no organization.
        assert_eq!(lookup(&rules, "12.81.96.1"), some(["1", "7018", "", ""]));
        // Not in the database: no match.
        assert_eq!(lookup(&rules, "10.0.0.1"), [None, None, None, None]);
    }

    #[test]
    fn both_databases() {
        let mut rules = RulesBuilder::new();
        let conf = format!(
            "SecGeoLookupDb {}\nSecAsnLookupDb {}\n{RULES}",
            data("GeoIP2-City-Test.mmdb"),
            data("GeoLite2-ASN-Test.mmdb")
        );
        rules.load(&conf).unwrap();
        // In the city database only, and in the ASN database only.
        let rules = rules.build();
        assert_eq!(lookup(&rules, "200.249.12.31"), some(["1", "", "", "BR"]));
        assert_eq!(lookup(&rules, "81.128.0.1"), some(["1", "2856", "BTnet UK Regional network", ""]));
        assert_eq!(lookup(&rules, "10.0.0.1"), [None, None, None, None]);
    }

    /// A merged rule set takes the database (an nginx location from its
    /// server), and the database is not a geolocation one.
    #[test]
    fn a_merged_rule_set_takes_it() {
        let mut parent = RulesBuilder::new();
        parent.load(&format!("SecAsnLookupDb {}\n", data("GeoLite2-ASN-Test.mmdb"))).unwrap();
        let mut child = RulesBuilder::new();
        child.load(RULES).unwrap();
        let parent = parent.build();
        child.merge(&parent).unwrap();
        assert!(child.properties.settings.geo_db.is_none());
        let child = child.build();
        assert_eq!(lookup(&child, "1.0.0.1")[1].as_deref(), Some("15169"));
    }

    #[test]
    fn a_file_that_does_not_open() {
        let bad = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
        for (conf, error) in [
            (format!("SecAsnLookupDb {bad}\n"), format!("Failed to load the ASN database from: {bad}. Can't open: ")),
            ("SecAsnLookupDb /nonexistent/asn.mmdb\n".to_string(), "Not able to open file".to_string()),
        ] {
            let mut rules = RulesBuilder::new();
            let err = rules.load(&conf).unwrap_err();
            assert!(err.message().contains(&error), "{err}");
        }
    }
}

/// Without the `maxmind` feature, `SecAsnLookupDb` is refused.
#[cfg(all(test, not(feature = "maxmind")))]
#[test]
fn asn_lookup_db_without_maxmind() {
    let mut rules = crate::rules_set::RulesBuilder::new();
    let err = rules.load("SecAsnLookupDb /etc/asn.mmdb\n").unwrap_err();
    assert!(err.message().contains("not compiled with GeoIP or MaxMind support"), "{err}");
}
