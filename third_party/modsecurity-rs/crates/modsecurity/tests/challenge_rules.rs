//! The rules of `rules/challenge.conf`, on requests: who gets the
//! challenge page, who is denied, and who goes through.

use modsecurity::{ModSecurity, Rules, RulesBuilder, Transaction};
use sha2::{Digest, Sha256};

const RULES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/challenge.conf");

const VISITOR: &str = "203.0.113.5";
const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
/// An address of Googlebot (`rules/challenge/crawlers.data`).
const GOOGLEBOT: &str = "66.249.64.1";

/// `rules/challenge.conf` after `before`, with little work to solve.
fn rules(before: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    let conf = format!("SecRuleEngine On\nSecChallengeDifficulty 8\n{before}\nInclude {RULES}\n");
    rules.load(&conf).unwrap_or_else(|e| panic!("{conf}: {e}"));
    rules.build()
}

struct Request<'r> {
    ip: &'r str,
    method: &'r str,
    uri: &'r str,
    headers: Vec<(&'r str, String)>,
}

impl<'r> Request<'r> {
    /// A browser loading a page.
    fn page(ip: &'r str) -> Self {
        let headers = vec![
            ("User-Agent", FIREFOX.to_string()),
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string()),
            ("Sec-Fetch-Mode", "navigate".to_string()),
        ];
        Request { ip, method: "GET", uri: "/", headers }
    }

    /// The same browser asking for something else than a page.
    fn image(ip: &'r str) -> Self {
        let headers = vec![
            ("User-Agent", FIREFOX.to_string()),
            ("Accept", "image/avif,image/webp,*/*".to_string()),
            ("Sec-Fetch-Mode", "no-cors".to_string()),
        ];
        Request { ip, method: "GET", uri: "/logo.png", headers }
    }

    /// curl, as it comes.
    fn curl(ip: &'r str) -> Self {
        let headers = vec![("User-Agent", "curl/8.5.0".to_string()), ("Accept", "*/*".to_string())];
        Request { ip, method: "GET", uri: "/", headers }
    }

    fn with(mut self, name: &'r str, value: &str) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    fn uri(self, uri: &'r str) -> Self {
        Request { uri, ..self }
    }

    fn method(self, method: &'r str) -> Self {
        Request { method, ..self }
    }
}

/// What a request got: the status it was denied with, and the token of the
/// challenge page (`TX:challenge`).
#[derive(Debug, PartialEq)]
struct Answer {
    status: Option<u16>,
    token: Option<String>,
}

impl Answer {
    const PASSED: Answer = Answer { status: None, token: None };

    fn is_challenge(&self) -> bool {
        self.status == Some(403) && self.token.is_some()
    }

    fn is_denial(&self) -> bool {
        self.status == Some(403) && self.token.is_none()
    }
}

fn run(rules: &Rules, r: &Request<'_>) -> Answer {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection(r.ip, 40000, "10.0.0.2", 443);
    t.process_uri(r.uri.as_bytes(), r.method.as_bytes(), b"2.0");
    for (name, value) in &r.headers {
        t.add_request_header(name.as_bytes(), value.as_bytes());
    }
    t.process_request_headers();
    let token = t.tx_var(b"challenge").map(|v| String::from_utf8(v.to_vec()).unwrap());
    Answer { status: t.intervention().map(|it| it.status), token }
}

/// `msc_pass=<token>.<nonce>`, as `challenge.js` makes it.
fn solved(token: &str) -> String {
    let bits: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
    let value = (0u64..)
        .map(|nonce| format!("{token}.{nonce}"))
        .find(|value| {
            let hash = Sha256::digest(value.as_bytes());
            u128::from_be_bytes(hash[..16].try_into().unwrap()).leading_zeros() >= bits
        })
        .unwrap();
    format!("msc_pass={value}")
}

/// A browser's first page load gets the challenge; with the cookie, its
/// pages and everything else go through.
#[test]
fn a_browser_solves_the_challenge() {
    let rules = rules("");
    let answer = run(&rules, &Request::page(VISITOR));
    assert!(answer.is_challenge(), "{answer:?}");
    let cookie = solved(answer.token.as_deref().unwrap());
    assert_eq!(run(&rules, &Request::page(VISITOR).with("Cookie", &cookie)), Answer::PASSED);
    assert_eq!(run(&rules, &Request::image(VISITOR).with("Cookie", &cookie)), Answer::PASSED);
    let post = Request::image(VISITOR).method("POST").with("Cookie", &format!("theme=dark; {cookie}"));
    assert_eq!(run(&rules, &post), Answer::PASSED);
}

/// A page load is told by `Sec-Fetch-Mode: navigate` or by an `Accept`
/// with `text/html` (a browser without Fetch Metadata), for GET and HEAD.
#[test]
fn page_loads_get_the_page() {
    let rules = rules("");
    let without_fetch_metadata = Request::curl(VISITOR).with("Accept", "text/html");
    let only_fetch_metadata = Request::curl(VISITOR).with("Sec-Fetch-Mode", "navigate");
    for request in [without_fetch_metadata, only_fetch_metadata, Request::page(VISITOR).method("HEAD")] {
        assert!(run(&rules, &request).is_challenge());
    }
}

/// Without the cookie, anything else is denied, with no page: curl, an
/// image, a POST of a page.
#[test]
fn other_requests_are_denied() {
    let rules = rules("");
    for request in [Request::curl(VISITOR), Request::image(VISITOR), Request::page(VISITOR).method("POST")] {
        let answer = run(&rules, &request);
        assert!(answer.is_denial(), "{} {}: {answer:?}", request.method, request.uri);
    }
}

/// `tx.challenge_other_requests=pass`: only page loads are challenged.
#[test]
fn other_requests_may_pass() {
    let rules = rules("SecAction \"id:1,phase:1,pass,nolog,setvar:tx.challenge_other_requests=pass\"");
    assert_eq!(run(&rules, &Request::curl(VISITOR)), Answer::PASSED);
    assert_eq!(run(&rules, &Request::image(VISITOR)), Answer::PASSED);
    assert!(run(&rules, &Request::page(VISITOR)).is_challenge());
}

/// A cookie that is not right: copied to another address or another
/// browser, not solved, or not a token.
#[test]
fn a_cookie_of_another_client_is_not_enough() {
    let rules = rules("");
    let cookie = solved(&run(&rules, &Request::page(VISITOR)).token.unwrap());
    let other_address = Request::page("203.0.113.6").with("Cookie", &cookie);
    assert!(run(&rules, &other_address).is_challenge());
    let mut other_browser = Request::page(VISITOR).with("Cookie", &cookie);
    other_browser.headers[0].1 = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0".to_string();
    assert!(run(&rules, &other_browser).is_challenge());
    assert!(run(&rules, &Request::curl(VISITOR).with("Cookie", &cookie)).is_denial());
    for cookie in ["msc_pass=", "msc_pass=1.2.3.4.5", "msc_pass=x"] {
        assert!(run(&rules, &Request::page(VISITOR).with("Cookie", cookie)).is_challenge(), "{cookie}");
    }
}

/// Googlebot's networks, robots.txt and /.well-known/ go through.
#[test]
fn what_robots_may_read() {
    let rules = rules("");
    assert_eq!(run(&rules, &Request::curl(GOOGLEBOT)), Answer::PASSED);
    assert_eq!(run(&rules, &Request::curl("2001:4860:4801:10::1")), Answer::PASSED);
    assert_eq!(run(&rules, &Request::curl(VISITOR).uri("/robots.txt")), Answer::PASSED);
    assert_eq!(run(&rules, &Request::curl(VISITOR).uri("/.well-known/security.txt")), Answer::PASSED);
    assert!(run(&rules, &Request::curl(VISITOR).uri("/robots.txt.bak")).is_denial());
}

/// An exception before the file, as `docs/challenge.md` shows it.
#[test]
fn an_exception_by_tag() {
    let rules =
        rules("SecRule REQUEST_URI \"@beginsWith /api/\" \"id:1000,phase:1,pass,nolog,ctl:ruleRemoveByTag=challenge\"");
    assert_eq!(run(&rules, &Request::curl(VISITOR).uri("/api/orders")), Answer::PASSED);
    assert!(run(&rules, &Request::curl(VISITOR).uri("/apix")).is_denial());
}

/// With the debug log at level 9, where every rule is evaluated in full,
/// the answers are the same as without it.
#[test]
fn the_same_with_the_debug_log() {
    let quiet = rules("");
    let logged = rules("SecDebugLog /dev/null\nSecDebugLogLevel 9");
    for request in [Request::page(VISITOR), Request::curl(VISITOR), Request::curl(GOOGLEBOT), Request::image(VISITOR)] {
        let (a, b) = (run(&quiet, &request), run(&logged, &request));
        assert_eq!((a.status, a.token.is_some()), (b.status, b.token.is_some()));
    }
}
