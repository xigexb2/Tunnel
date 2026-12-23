//! What the tests of the plan run and compare: a request and how a server
//! runs it ([`Scenario`]), everything a transaction lets see ([`Seen`]),
//! generated rule sets ([`generate`]) and OWASP CRS ([`crs`]).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::audit_log::{Parts, format};
use crate::instance::{ModSecurity, ServerLogEntry, ServerLogFormat};
use crate::rule::Id;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;
use modsecurity_collections::KeyExclusions;

/// A call of a transaction that evaluates a phase (`process_uri` comes
/// with the first that is not the connection's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Connection,
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    Logging,
}

impl Call {
    pub(super) const ALL: [Call; 6] = [
        Call::Connection,
        Call::RequestHeaders,
        Call::RequestBody,
        Call::ResponseHeaders,
        Call::ResponseBody,
        Call::Logging,
    ];
}

/// A request and how a server runs it.
#[derive(Debug, Clone)]
pub(super) struct Scenario {
    pub(super) uri: &'static str,
    pub(super) headers: Vec<(&'static str, String)>,
    pub(super) body: Vec<u8>,
    pub(super) calls: Vec<Call>,
    /// The server takes the intervention after each call; otherwise it
    /// stays pending for the next phases.
    pub(super) takes_interventions: bool,
    /// The `TX` values the connector sets before the request headers phase
    /// (`set_tx_var`).
    pub(super) tx_vars: Vec<(&'static str, &'static str)>,
}

/// Everything a transaction lets a server, a rule or a log see.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Seen {
    /// After each call: the intervention (taken or pending), the skip in
    /// progress, the records the rules named (`initcol`, `setsid`, `setuid`,
    /// `setrsc`), and `TX` in the order of the collection.
    pub(super) after_calls: Vec<String>,
    /// The rule messages: the id of the rule and the log line.
    pub(super) messages: Vec<(Option<crate::rule::Id>, String)>,
    server_log: Vec<String>,
    /// The audit log entry with every part, in both formats.
    audit: (String, String),
}

fn tx_of(t: &Transaction<'_>) -> Vec<(String, String)> {
    let mut values = Vec::new();
    t.collections.tx.resolve_all(&mut values, &KeyExclusions::default());
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    values.iter().map(|v| (text(v.key()), text(v.value()))).collect()
}

pub(super) fn see(rules: &Rules, scenario: &Scenario) -> Seen {
    let server_log = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let lines = server_log.clone();
    ms.set_server_log_cb(
        ServerLogFormat::Text,
        Box::new(move |_, entry| {
            let line = match entry {
                ServerLogEntry::Text(text) => text.to_string(),
                ServerLogEntry::RuleMessage(message, t) => message.error_log(t),
            };
            lines.lock().unwrap().push(line);
        }),
    );
    // The same id and time: they are in the logs.
    let mut t = Transaction::with_id(&ms, rules, "scenario", None);
    t.time_stamp = 1_700_000_000;
    let mut after_calls = Vec::new();
    let mut has_uri = false;
    for call in &scenario.calls {
        if *call != Call::Connection && !has_uri {
            t.process_uri(scenario.uri.as_bytes(), b"POST", b"1.1");
            has_uri = true;
        }
        match call {
            Call::Connection => t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80),
            Call::RequestHeaders => {
                for (name, value) in &scenario.headers {
                    t.add_request_header(name.as_bytes(), value.as_bytes());
                }
                for (key, value) in &scenario.tx_vars {
                    t.set_tx_var(key.as_bytes(), value.as_bytes());
                }
                t.process_request_headers()
            }
            Call::RequestBody => {
                t.append_request_body(&scenario.body);
                t.process_request_body()
            }
            Call::ResponseHeaders => t.process_response_headers(200, "HTTP/1.1"),
            Call::ResponseBody => t.process_response_body(),
            Call::Logging => t.process_logging(),
        }
        let pending = format!("{:?}", t.outcome.intervention);
        let taken = if scenario.takes_interventions { t.intervention() } else { None };
        let named = [&t.collections.ip, &t.collections.session, &t.collections.user, &t.collections.resource]
            .map(|collection| String::from_utf8_lossy(collection.key()).into_owned());
        after_calls.push(format!(
            "{call:?}: {pending} {taken:?} marker {:?} skip {} allow {:?} records {named:?} TX {:?}",
            t.eval.marker,
            t.eval.skip_next,
            t.eval.allow_type,
            tx_of(&t)
        ));
    }
    let messages = t.rule_messages().iter().map(|m| (m.rule_id(), m.error_log(&t))).collect();
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    let audit = (text(format::json(&t, Parts::all())), text(format::native(&t, Parts::all(), "-z--", "")));
    drop(t);
    let server_log = server_log.lock().unwrap().clone();
    Seen { after_calls, messages, server_log, audit }
}

/// The ways a server calls a transaction of a generated rule set: every
/// phase, phases left out (the connection's, one in the middle, the last
/// ones), a phase twice, and one order drawn for the seed.
pub(super) fn call_orders(random: &mut Random) -> Vec<Vec<Call>> {
    use Call::*;
    let mut drawn: Vec<Call> = Call::ALL.into_iter().filter(|_| random.chance(75)).collect();
    if random.chance(40) && !drawn.is_empty() {
        let again = drawn[random.below(drawn.len())];
        drawn.insert(random.below(drawn.len() + 1), again);
    }
    vec![
        Call::ALL.to_vec(),
        Call::ALL[1..].to_vec(),
        vec![Connection, RequestHeaders, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestBody, Logging],
        vec![Connection, RequestBody, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestHeaders, RequestBody, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestBody, RequestBody, ResponseHeaders, ResponseBody, Logging, Logging],
        drawn,
    ]
}

// ---------------------------------------------------------------------
// Generated rule sets
// ---------------------------------------------------------------------

/// Numbers for the generated rule sets: those of a seed are always the
/// same.
pub(super) struct Random(rand::rngs::StdRng);

impl Random {
    pub(super) fn new(seed: u64) -> Self {
        Random(rand::SeedableRng::seed_from_u64(seed))
    }

    pub(super) fn below(&mut self, n: usize) -> usize {
        rand::Rng::random_range(&mut self.0, 0..n)
    }

    pub(super) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    pub(super) fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

const KEYS: [&str; 4] = ["a", "b", "c", "d"];
const MARKERS: [&str; 3] = ["M1", "M2", "M3"];

fn operator(random: &mut Random) -> String {
    let negation = if random.chance(20) { "!" } else { "" };
    let operator = match random.below(11) {
        0 => format!("@eq {}", random.below(4)),
        1 => format!("@lt {}", random.below(4)),
        2 => format!("@le {}", random.below(4)),
        3 => format!("@gt {}", random.below(4)),
        4 => format!("@ge {}", random.below(4)),
        5 => format!("@streq {}", random.pick(&["0", "1", "2", "x1y"])),
        6 => format!("@contains {}", random.pick(&["1", "x", "-"])),
        7 => format!("@beginsWith {}", random.pick(&["1", "x", "-"])),
        8 => format!("@endsWith {}", random.pick(&["1", "y", "2"])),
        9 => "@within 1 2 x1y".to_string(),
        _ => format!("@rx {}", random.pick(&["^[12]$", "^-?\\d+$", "x.y", "^$"])),
    };
    format!("{negation}{operator}")
}

fn set_var(random: &mut Random) -> String {
    let key = random.pick(&KEYS);
    let other = random.pick(&KEYS);
    let n = random.below(4);
    match random.below(40) {
        0..=11 => format!("setvar:tx.{key}={n}"),
        12..=16 => format!("setvar:tx.{key}=+{n}"),
        17..=18 => format!("setvar:tx.{key}=-{n}"),
        19..=20 => format!("setvar:tx.{key}"),
        21..=24 => format!("setvar:!tx.{key}"),
        25..=29 => format!("setvar:tx.{key}=%{{tx.{other}}}"),
        30..=31 => format!("setvar:tx.{key}=x%{{tx.{other}}}y"),
        32..=33 => format!("setvar:tx.{key}=+%{{tx.{other}}}"),
        34..=35 => format!("setvar:tx.{}=x", key.to_ascii_uppercase()),
        // A key with a macro: `a` followed by nothing or by a value.
        36..=37 => format!("setvar:tx.{key}%{{tx.{other}}}=7"),
        38 => format!("setvar:tx.%{{tx.{other}}}=8"),
        _ => format!("setvar:tx.{key}=%{{ARGS.x}}"),
    }
}

/// The targets, the operator and the first actions of a `SecRule`: one
/// that reads TX, or (`of_request`) one that depends on the request.
fn condition(random: &mut Random, of_request: bool) -> String {
    if of_request {
        return "ARGS:x \"@streq 1\" \"".to_string();
    }
    let target = |random: &mut Random| format!("{}TX:{}", if random.chance(30) { "&" } else { "" }, random.pick(&KEYS));
    let mut targets = target(random);
    if random.chance(20) {
        targets += &format!("|{}", target(random));
    }
    if random.chance(5) {
        targets += &format!("|!TX:{}", random.pick(&KEYS));
    }
    let transformation = match random.below(12) {
        0 => "t:length,",
        1 => "t:none,",
        _ => "",
    };
    format!("{targets} \"{}\" \"{transformation}", operator(random))
}

/// The rule set of `seed`: rules of every phase that read and write `TX`
/// (a few depend on the request), alone and in chains, with skips,
/// markers, disruptive actions, `ctl` actions and directives that remove
/// or update a rule.
pub(super) fn generate(seed: u64) -> String {
    let mut random = Random::new(seed);
    let random = &mut random;
    let mut conf = "SecRuleEngine On\n".to_string();
    if random.chance(15) {
        let phase = 1 + random.below(2);
        let disruptive = random.pick(&["pass", "pass", "deny,status:403", "allow:phase"]);
        conf += &format!("SecDefaultAction \"phase:{phase},{disruptive},log,{}\"\n", set_var(random));
    }
    let count = 4 + random.below(12);
    for n in 0..count {
        if random.chance(12) {
            conf += &format!("SecMarker {}\n", random.pick(&MARKERS));
            continue;
        }
        let id = 100 + n as Id;
        let phase = random.below(6);
        let of_request = random.chance(10);
        let mut actions = format!("id:{id},phase:{phase}");
        actions += match (of_request, random.below(20)) {
            (true, 0..=2) => ",deny,status:403,nolog",
            // The status is the one a `status` action left pending.
            (true, 3) => ",deny,log,noauditlog",
            (true, 4) => ",allow,nolog",
            (true, 5) => ",allow:phase,nolog",
            (true, 6) => ",allow:request,nolog",
            (false, 0) => match random.below(4) {
                0 => ",pass,log",
                1 => ",pass",
                2 => ",deny,status:403,nolog",
                _ => ",block,nolog,auditlog",
            },
            // A status stays pending, until a `pass` drops it (the rule's
            // own would).
            (_, 7) => ",nolog,status:404",
            // Without `pass`, a pending status stays.
            (false, 8) => ",nolog",
            _ => ",pass,nolog",
        };
        for _ in 0..random.below(3) {
            actions += &format!(",{}", set_var(random));
        }
        if random.chance(25) {
            actions += &format!(",skipAfter:{}", random.pick(&["M1", "M2", "M3", "NOWHERE"]));
        }
        if random.chance(10) {
            actions += &format!(",skip:{}", random.below(4));
        }
        if random.chance(15) {
            actions += ",tag:'t1'";
        }
        // Names the record of a collection, on every match of the rule.
        if random.chance(5) {
            actions +=
                random.pick(&[",initcol:ip=generated", ",setsid:generated", ",setuid:generated", ",setrsc:generated"]);
        }
        match random.below(60) {
            0 => actions += &format!(",ctl:ruleRemoveById={}", 100 + random.below(count)),
            1 => actions += &format!(",ctl:ruleRemoveById={}-{}", 100 + random.below(count), 100 + count),
            2 | 6 => actions += ",ctl:ruleRemoveByTag=t1",
            3 => {
                actions += &format!(",ctl:ruleRemoveTargetById={};TX:{}", 100 + random.below(count), random.pick(&KEYS))
            }
            4 => actions += ",capture",
            5 => actions += ",severity:5",
            7 => actions += ",ctl:ruleEngine=DetectionOnly",
            8 => actions += ",ctl:ruleEngine=On",
            _ => {}
        }
        if !of_request && random.chance(25) {
            conf += &format!("SecAction \"{actions}\"\n");
            continue;
        }
        let mut links = 1;
        let mut rule = format!("SecRule {}{actions}", condition(random, of_request));
        while links < 3 && random.chance(20) {
            let of_request = random.chance(8);
            let mut actions = "t:none".to_string();
            if random.chance(40) {
                actions += &format!(",{}", set_var(random));
            }
            if random.chance(10) {
                actions += &format!(",skipAfter:{}", random.pick(&MARKERS));
            }
            rule += &format!(",chain\"\n    SecRule {}{actions}", condition(random, of_request));
            links += 1;
        }
        conf += &format!("{rule}\"\n");
    }
    if random.chance(8) {
        conf += &format!("SecRuleRemoveById {}\n", 100 + random.below(count));
    }
    if random.chance(8) {
        conf += &format!("SecRuleUpdateActionById {} \"{}\"\n", 100 + random.below(count), set_var(random));
    }
    conf
}

/// The seeds of the generated rule sets of a test: `default` of them, or
/// the ones of `GENERATED_SEEDS=first..last`, to run more than the suite
/// does.
pub(super) fn seeds(default: u64) -> std::ops::Range<u64> {
    match std::env::var("GENERATED_SEEDS") {
        Ok(range) => {
            let (first, last) = range.split_once("..").expect("GENERATED_SEEDS=first..last");
            first.parse().expect("a number")..last.parse().expect("a number")
        }
        Err(_) => 0..default,
    }
}

// ---------------------------------------------------------------------
// OWASP CRS
// ---------------------------------------------------------------------

/// `CRS_DIR`: an OWASP CRS checkout.
pub(super) fn crs_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("CRS_DIR")?);
    dir.join("rules").is_dir().then_some(dir)
}

/// CRS with its stock setup, blocking, and `after_setup` between the setup
/// and the rules.
pub(super) fn crs(dir: &Path, after_setup: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    // The rule is the one of `modsecurity.conf-recommended`.
    let engine = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecResponseBodyAccess On
        SecRule REQUEST_HEADERS:Content-Type "^application/json" \
            "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
    "#;
    rules.load(engine).unwrap();
    rules.load_file(&dir.join("crs-setup.conf.example")).unwrap();
    rules.load(after_setup).unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("rules")).unwrap().map(|e| e.unwrap().path()).collect();
    files.retain(|path| path.extension().is_some_and(|e| e == "conf"));
    files.sort();
    for file in files {
        rules.load_file(&file).unwrap_or_else(|e| panic!("{}: {}", file.display(), e.message()));
    }
    rules.build()
}

/// Requests for CRS: benign ones and attacks.
pub(super) fn crs_scenarios() -> Vec<(&'static str, Scenario)> {
    let request = |uri, user_agent: &str, content_type: &str, body: &[u8]| {
        let mut headers = vec![
            ("Host", "example.com".to_string()),
            ("User-Agent", user_agent.to_string()),
            ("Accept", "text/html,application/json;q=0.9,*/*;q=0.8".to_string()),
        ];
        if !body.is_empty() {
            headers.push(("Content-Type", content_type.to_string()));
            headers.push(("Content-Length", body.len().to_string()));
        }
        Scenario {
            uri,
            headers,
            body: body.to_vec(),
            calls: Call::ALL.to_vec(),
            takes_interventions: true,
            tx_vars: Vec::new(),
        }
    };
    let browser = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
    let form = "application/x-www-form-urlencoded";
    let mut scenarios = vec![
        ("a benign GET", request("/index.html?page=2&sort=name", browser, "", b"")),
        (
            "an SQL injection in a query argument",
            request("/items?id=1%27%20OR%20%271%27=%271%27--%20", browser, "", b""),
        ),
        ("an XSS in a POST body", request("/comment", browser, form, b"text=%3Cscript%3Ealert(1)%3C%2Fscript%3E&ok=1")),
        (
            "a benign JSON body",
            request(
                "/api/items",
                browser,
                "application/json",
                br#"{"name": "chair", "tags": ["a", "b"], "price": 12.5}"#,
            ),
        ),
        (
            "an attack in a JSON body",
            request("/api/items", browser, "application/json", br#"{"name": "x' UNION SELECT password FROM users--"}"#),
        ),
        ("a scanner user agent", request("/", "Mozilla/5.0 (compatible; Nikto/2.1.6)", "", b"")),
        ("a path traversal", request("/download?file=../../../../etc/passwd", browser, "", b"")),
        ("a benign form", request("/login", browser, form, b"user=alice&password=correct+horse")),
    ];
    // Servers that leave the intervention pending, a phase out, or that
    // answer after the request headers.
    let attack = scenarios[1].1.clone();
    scenarios
        .push(("an attack whose intervention is not taken", Scenario { takes_interventions: false, ..attack.clone() }));
    let calls = vec![Call::Connection, Call::RequestHeaders, Call::ResponseHeaders, Call::ResponseBody, Call::Logging];
    scenarios.push(("an attack without the request body phase", Scenario { calls, ..attack.clone() }));
    scenarios.push((
        "an attack without the connection phase",
        Scenario { calls: Call::ALL[1..].to_vec(), ..attack.clone() },
    ));
    let calls = vec![Call::Connection, Call::RequestHeaders, Call::Logging];
    scenarios.push(("a benign request answered after its headers", Scenario { calls, ..scenarios[0].1.clone() }));
    scenarios
}
