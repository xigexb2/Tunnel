//! The variables whose value is computed when they are evaluated: `TIME*`,
//! `DURATION`, `MODSEC_BUILD`, `HIGHEST_SEVERITY`, `REMOTE_USER`,
//! `WEBAPPID` and `CHALLENGE_TOKEN`.

use crate::instance::{MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM};
use crate::transaction::Transaction;
use crate::utils::system::{localtime, now, strftime_local};
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Computed {
    /// A new challenge token for the client (see [`crate::challenge`]).
    ChallengeToken,
    /// The time since the transaction was created, in seconds.
    Duration,
    ModsecBuild,
    HighestSeverity,
    RemoteUser,
    WebAppId,
    /// `TIME`: `HH:MM:SS`.
    Time,
    TimeDay,
    TimeEpoch,
    TimeHour,
    TimeMin,
    /// The month, 1 to 12, not zero padded.
    TimeMon,
    TimeSec,
    TimeWDay,
    TimeYear,
}

impl Computed {
    /// Each by its name.
    const NAMES: [(&str, Computed); 15] = [
        ("CHALLENGE_TOKEN", Computed::ChallengeToken),
        ("DURATION", Computed::Duration),
        ("HIGHEST_SEVERITY", Computed::HighestSeverity),
        ("MODSEC_BUILD", Computed::ModsecBuild),
        ("REMOTE_USER", Computed::RemoteUser),
        ("TIME", Computed::Time),
        ("TIME_DAY", Computed::TimeDay),
        ("TIME_EPOCH", Computed::TimeEpoch),
        ("TIME_HOUR", Computed::TimeHour),
        ("TIME_MIN", Computed::TimeMin),
        ("TIME_MON", Computed::TimeMon),
        ("TIME_SEC", Computed::TimeSec),
        ("TIME_WDAY", Computed::TimeWDay),
        ("TIME_YEAR", Computed::TimeYear),
        ("WEBAPPID", Computed::WebAppId),
    ];

    /// The variable named `name`, in upper case.
    pub(crate) fn parse(name: &str) -> Option<Computed> {
        Self::NAMES.iter().find(|(n, _)| *n == name).map(|(_, computed)| *computed)
    }

    fn name(self) -> &'static str {
        Self::NAMES.iter().find(|(_, computed)| *computed == self).map_or("", |(name, _)| name)
    }

    /// Adds the value to `values`, under the name of the variable whatever
    /// its spelling in the rule.
    pub(crate) fn evaluate(self, var: &Variable, t: &Transaction<'_>, values: &mut Vec<VariableValue>) {
        let local = |fmt: &str| strftime_local(now(), fmt);
        let value = match self {
            Computed::ChallengeToken => crate::challenge::token_for(t),
            // Elapsed time on the monotonic clock: waiting counts, a change
            // of the system time does not. In seconds with six decimals:
            // the regression test issue-1725.json expects `0.[0-9]+`. (The
            // reference manual says milliseconds.)
            Computed::Duration => format!("{:.6}", t.created.elapsed().as_secs_f64()),
            // Each part is zero padded to two digits.
            Computed::ModsecBuild => format!(
                "{:0>2}{:0>2}{:0>2}{:0>2}",
                MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM
            ),
            // This one is named as written in the rule.
            Computed::HighestSeverity => {
                let severity = t.outcome.highest_severity_value().to_string();
                return values.push(VariableValue::new(var.full_name().as_bytes(), severity.as_bytes()));
            }
            Computed::RemoteUser => {
                // At the place of the header it is decoded from.
                if let Some((header, user)) = remote_user(t) {
                    let mut value = VariableValue::new(self.name().as_bytes(), &user);
                    value.reserve_origin(header.origin().len());
                    for origin in header.origin() {
                        value.add_origin(*origin);
                    }
                    values.push(value);
                }
                return;
            }
            Computed::WebAppId => {
                return values.push(VariableValue::new(self.name().as_bytes(), t.rules.properties.web_app_id()));
            }
            Computed::Time => local("%H:%M:%S"),
            Computed::TimeDay => local("%d"),
            Computed::TimeEpoch => now().to_string(),
            Computed::TimeHour => local("%H"),
            Computed::TimeMin => local("%M"),
            // jiff months are 1 to 12.
            Computed::TimeMon => localtime(now()).month().to_string(),
            Computed::TimeSec => local("%S"),
            Computed::TimeWDay => local("%u"),
            Computed::TimeYear => local("%Y"),
        };
        values.push(VariableValue::new(self.name().as_bytes(), value.as_bytes()));
    }
}

/// The `Authorization` header (the last one of a request with several) and
/// the user name decoded from it (HTTP Basic authentication).
fn remote_user(t: &Transaction<'_>) -> Option<(VariableValue, Vec<u8>)> {
    let mut headers = Vec::new();
    t.vars.request_headers.resolve_key(b"authorization", &mut headers);
    let header = headers.into_iter().next()?;
    let value = header.value();
    let base64: &[u8] = if value.starts_with(b"Basic ") { &value[6..] } else { b"" };
    // Read as a C string: up to the first NUL byte.
    let decoded = modsecurity_codec::base64::decode(modsecurity_codec::chars::c_str(base64))?;
    let pos = decoded.iter().position(|&c| c == b':')?;
    let user = decoded[..pos].to_vec();
    Some((header, user))
}

/// The `REMOTE_USER` value of `t` (empty when there is none), for the
/// audit log.
pub(crate) fn remote_user_name(t: &Transaction<'_>) -> Vec<u8> {
    remote_user(t).map(|(_, user)| user).unwrap_or_default()
}
