//! The challenge tokens: issue and verify, then `SecChallengeKey`,
//! `CHALLENGE_TOKEN` and `@verifyChallenge` on transactions.

use super::*;
use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};

const NOW: i64 = 1_765_700_000;

fn keys(key: &[u8]) -> ChallengeKeys {
    ChallengeKeys::with(None, key.to_vec())
}

fn client<'a>(address: &'a str, user_agent: &'a str) -> Client<'a> {
    Client { address, user_agent: user_agent.as_bytes() }
}

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

/// `<token>.<nonce>` with the first nonce (0, 1, 2, ... in decimal) that
/// does the work, as `rules/challenge/challenge.js` looks for it.
fn solve(token: &str) -> String {
    let difficulty: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
    (0u64..)
        .map(|nonce| format!("{token}.{nonce}"))
        .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) >= difficulty)
        .unwrap()
}

/// A value whose work is not done: a nonce whose hash starts with a one.
fn unsolved(token: &str) -> String {
    (0u64..)
        .map(|nonce| format!("{token}.{nonce}"))
        .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) == 0)
        .unwrap()
}

#[test]
fn leading_zero_bits_counts_bits() {
    assert_eq!(leading_zero_bits(&[0x80]), 0);
    assert_eq!(leading_zero_bits(&[0x01]), 7);
    assert_eq!(leading_zero_bits(&[0, 0x10, 0xff]), 11);
    assert_eq!(leading_zero_bits(&[0, 0]), 16);
}

/// The value the JavaScript solver is tested with
/// (`rules/challenge/test.mjs`), also computed with Python's `hmac` and
/// `hashlib`: the same key, time, client and difficulty give the same
/// token and the same first nonce.
#[test]
fn the_vector_shared_with_the_solver() {
    let token = issue(&keys(&[b'k'; 32]), NOW, 12, &client("192.0.2.1", BROWSER));
    assert_eq!(token, "1.1765700000.12.M-h89syp_0m2HqA096Df_w");
    assert_eq!(solve(&token), "1.1765700000.12.M-h89syp_0m2HqA096Df_w.204");
}

#[test]
fn a_solved_token_verifies() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let value = solve(&issue(&k, NOW, 10, &c));
    assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    // Until the end of its lifetime.
    assert_eq!(verify(&k, NOW + 3600, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&k, NOW + 3601, 3600, &c, value.as_bytes()), Err(Rejected::Expired));
    // A little before it was issued (another server's clock), not much.
    assert_eq!(verify(&k, NOW - 60, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&k, NOW - 61, 3600, &c, value.as_bytes()), Err(Rejected::Expired));
}

#[test]
fn difficulty_zero_needs_no_work() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let value = format!("{}.x", issue(&k, NOW, 0, &c));
    assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
}

#[test]
fn the_work_must_be_done() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 10, &c);
    assert_eq!(verify(&k, NOW, 3600, &c, unsolved(&token).as_bytes()), Err(Rejected::NoWork));
}

#[test]
fn a_token_is_bound_to_its_client() {
    let k = keys(&[7; 32]);
    let value = solve(&issue(&k, NOW, 8, &client("192.0.2.1", BROWSER)));
    let check = |address, user_agent| verify(&k, NOW, 3600, &client(address, user_agent), value.as_bytes());
    assert_eq!(check("192.0.2.2", BROWSER), Err(Rejected::Forged));
    assert_eq!(check("192.0.2.1", "curl/8.5.0"), Err(Rejected::Forged));
    assert_eq!(check("192.0.2.1", ""), Err(Rejected::Forged));
    // The IPv4 address mapped in IPv6 is the same client.
    assert_eq!(check("::ffff:192.0.2.1", BROWSER), Ok(Level::ProofOfWork));

    // An IPv6 client by its /64.
    let value = solve(&issue(&k, NOW, 8, &client("2001:db8:1:2::10", BROWSER)));
    let check = |address| verify(&k, NOW, 3600, &client(address, BROWSER), value.as_bytes());
    assert_eq!(check("2001:db8:1:2:ffff::1"), Ok(Level::ProofOfWork));
    assert_eq!(check("2001:db8:1:3::10"), Err(Rejected::Forged));
}

#[test]
fn a_changed_token_does_not_verify() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 8, &c);
    let fields: Vec<&str> = token.split('.').collect();
    // A later time, or less work, than the server asked for.
    for changed in [format!("1.{}.{}.{}", NOW + 3000, fields[2], fields[3]), format!("1.{}.0.{}", NOW, fields[3])] {
        assert_eq!(verify(&k, NOW, 3600, &c, format!("{changed}.x").as_bytes()), Err(Rejected::Forged), "{changed}");
    }
    // Another key.
    let other = keys(&[8; 32]);
    assert_eq!(verify(&other, NOW, 3600, &c, solve(&token).as_bytes()), Err(Rejected::Forged));
}

#[test]
fn values_that_are_not_tokens() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 0, &c);
    let fields: Vec<&str> = token.split('.').collect();
    let mac = fields[3];
    for value in [
        String::new(),
        "x".to_string(),
        token.clone(),
        format!("{token}."),
        format!("{token}.a.b"),
        format!("{token}.a-b"),
        format!("{token}.{}", "1".repeat(65)),
        format!("2.{NOW}.0.{mac}.1"),
        format!("1.0{NOW}.0.{mac}.1"),
        format!("1.{NOW}.00.{mac}.1"),
        format!("1.+{NOW}.0.{mac}.1"),
        format!("1.{NOW}.33.{mac}.1"),
        format!("1.{NOW}.0.{mac}A.1"),
        format!("1.{NOW}.0.{}.1", &mac[1..]),
        format!("1.{NOW}.0.{mac}=.1"),
        format!("1.99999999999999999999.0.{mac}.1"),
    ] {
        assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
    assert_eq!(verify(&k, NOW, 3600, &c, b"1.\xff.0.x.1"), Err(Rejected::Malformed));
}

#[test]
fn every_key_verifies_and_the_first_signs() {
    let old = vec![1; 32];
    let new = vec![2; 32];
    let c = client("192.0.2.1", BROWSER);
    let rotated = ChallengeKeys::with(Some(&keys(&new)), old.clone());
    let by_old = solve(&issue(&keys(&old), NOW, 8, &c));
    assert_eq!(verify(&rotated, NOW, 3600, &c, by_old.as_bytes()), Ok(Level::ProofOfWork));
    let by_rotated = solve(&issue(&rotated, NOW, 8, &c));
    assert_eq!(verify(&keys(&new), NOW, 3600, &c, by_rotated.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&keys(&old), NOW, 3600, &c, by_rotated.as_bytes()), Err(Rejected::Forged));
}

// --- Passes and tokens as issued (challenge providers) ---------------------

#[test]
fn a_pass_verifies_for_its_client_until_it_expires() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let pass = issue_pass(&k, NOW, &c);
    assert!(pass.starts_with(&format!("2.{NOW}.")), "{pass}");
    assert_eq!(verify(&k, NOW, 3600, &c, pass.as_bytes()), Ok(Level::Interactive));
    assert_eq!(verify(&k, NOW + 3600, 3600, &c, pass.as_bytes()), Ok(Level::Interactive));
    assert_eq!(verify(&k, NOW + 3601, 3600, &c, pass.as_bytes()), Err(Rejected::Expired));
    assert_eq!(verify(&k, NOW - 61, 3600, &c, pass.as_bytes()), Err(Rejected::Expired));
    for other in [client("192.0.2.2", BROWSER), client("192.0.2.1", "curl/8.5.0")] {
        assert_eq!(verify(&k, NOW, 3600, &other, pass.as_bytes()), Err(Rejected::Forged));
    }
    assert_eq!(verify(&keys(&[8; 32]), NOW, 3600, &c, pass.as_bytes()), Err(Rejected::Forged));
}

/// The mac of a token is not the mac of a pass, nor the other way round:
/// a token given to a page (not solved) is no pass, and a pass is no
/// solved token.
#[test]
fn a_token_and_a_pass_are_not_each_other() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 0, &c);
    let mac = token.rsplit_once('.').unwrap().1;
    assert_eq!(verify(&k, NOW, 3600, &c, format!("2.{NOW}.{mac}").as_bytes()), Err(Rejected::Forged));
    let pass = issue_pass(&k, NOW, &c);
    let pass_mac = pass.rsplit_once('.').unwrap().1;
    let as_token = format!("1.{NOW}.0.{pass_mac}");
    assert_eq!(verify(&k, NOW, 3600, &c, format!("{as_token}.x").as_bytes()), Err(Rejected::Forged));
    assert_eq!(verify_token(&k, NOW, 3600, &c, as_token.as_bytes()), Err(Rejected::Forged));
}

#[test]
fn values_that_are_not_passes() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let pass = issue_pass(&k, NOW, &c);
    let mac = pass.rsplit_once('.').unwrap().1;
    for value in [
        "2".to_string(),
        "2.".to_string(),
        format!("2.{NOW}"),
        format!("2.{NOW}."),
        format!("2.0{NOW}.{mac}"),
        format!("2.{NOW}.{mac}.x"),
        format!("2.{NOW}.{}", &mac[1..]),
        format!("2..{NOW}.{mac}"),
    ] {
        assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
}

#[test]
fn a_token_as_issued_verifies_without_work() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 18, &c);
    assert_eq!(verify_token(&k, NOW, 3600, &c, token.as_bytes()), Ok(()));
    assert_eq!(verify_token(&k, NOW + 3601, 3600, &c, token.as_bytes()), Err(Rejected::Expired));
    assert_eq!(verify_token(&k, NOW, 3600, &client("192.0.2.2", BROWSER), token.as_bytes()), Err(Rejected::Forged));
    // Solved, or a pass: not a token as issued.
    for value in [format!("{token}.1"), issue_pass(&k, NOW, &c), String::new(), "1.2.3".to_string()] {
        assert_eq!(verify_token(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
}

// --- On transactions -----------------------------------------------------

/// A key file in a new directory.
fn key_file(content: &[u8]) -> String {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("msc-challenge-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("challenge.key");
    std::fs::write(&file, content).unwrap();
    file.to_str().unwrap().to_string()
}

/// The rules of a challenge: a request without a solved token is denied,
/// with a new token in `TX:challenge`. (`!@verifyChallenge` on the cookie
/// would not run without the cookie: a rule runs on the values there are.)
const CHALLENGE: &str = "SecRuleEngine On\n\
    SecRule REQUEST_COOKIES:msc_pass \"@verifyChallenge\" \"id:1,phase:1,pass,nolog,skipAfter:END_CHALLENGE\"\n\
    SecAction \"id:2,phase:1,deny,status:403,setvar:tx.challenge=%{CHALLENGE_TOKEN}\"\n\
    SecMarker END_CHALLENGE\n";

fn load(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{conf}: {e}"));
    rules.build()
}

/// A request from `address` with the browser's User-Agent and `cookie`;
/// the status it was denied with, and `TX:challenge`.
fn request(rules: &Rules, address: &str, cookie: Option<&str>) -> (Option<u16>, Option<String>) {
    let ms = ModSecurity::new();
    let mut t = crate::transaction::Transaction::new(&ms, rules, None);
    t.process_connection(address, 40000, "10.0.0.2", 443);
    t.process_uri(b"/", b"GET", b"1.1");
    t.add_request_header(b"User-Agent", BROWSER.as_bytes());
    if let Some(cookie) = cookie {
        t.add_request_header(b"Cookie", format!("msc_pass={cookie}").as_bytes());
    }
    t.process_request_headers();
    let token = t.collections.tx.get(b"challenge").map(|v| String::from_utf8(v.to_vec()).unwrap());
    (t.intervention().map(|it| it.status), token)
}

#[test]
fn a_challenge_on_a_transaction() {
    let key = key_file(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    // Without a debug log and with one.
    for debug in ["", "SecDebugLogLevel 9\n"] {
        let rules = load(&format!("SecChallengeKey {key}\nSecChallengeDifficulty 8\n{debug}{CHALLENGE}"));
        let (status, token) = request(&rules, "192.0.2.1", None);
        assert_eq!(status, Some(403));
        let token = token.expect("a token in TX:challenge");
        assert!(token.starts_with("1.") && token.split('.').nth(2) == Some("8"), "{token}");

        let value = solve(&token);
        assert_eq!(request(&rules, "192.0.2.1", Some(&value)), (None, None));
        // From another address, or not solved.
        assert_eq!(request(&rules, "192.0.2.9", Some(&value)).0, Some(403));
        assert_eq!(request(&rules, "192.0.2.1", Some(&unsolved(&token))).0, Some(403));
        assert_eq!(request(&rules, "192.0.2.1", Some("garbage")).0, Some(403));
    }
}

/// The token of one rule set verifies in another with the same key
/// (another nginx location, another server).
#[test]
fn rule_sets_with_the_same_key_agree() {
    let key = key_file(&[b'a'; 40]);
    let a = load(&format!("SecChallengeKey {key}\nSecChallengeDifficulty 4\n{CHALLENGE}"));
    let b = load(&format!("SecChallengeKey {key}\n{CHALLENGE}"));
    let value = solve(&request(&a, "192.0.2.1", None).1.unwrap());
    assert_eq!(request(&b, "192.0.2.1", Some(&value)).0, None);

    let other = load(&format!("SecChallengeKey {}\n{CHALLENGE}", key_file(&[b'b'; 40])));
    assert_eq!(request(&other, "192.0.2.1", Some(&value)).0, Some(403));
}

/// Without `SecChallengeKey`, the rule sets of the process share a random
/// key.
#[test]
fn without_a_key_the_process_has_one() {
    let a = load(&format!("SecChallengeDifficulty 4\n{CHALLENGE}"));
    let b = load(CHALLENGE);
    let value = solve(&request(&a, "192.0.2.1", None).1.unwrap());
    assert_eq!(request(&b, "192.0.2.1", Some(&value)).0, None);
}

/// A rule set merged into another (an nginx location in a server) takes
/// its key unless it has one.
#[test]
fn a_merged_rule_set_takes_the_key() {
    let key = key_file(&[b'c'; 32]);
    let parent = load(&format!("SecChallengeKey {key}\nSecChallengeDifficulty 4\n"));
    let mut child = load(CHALLENGE).into_builder();
    child.merge(&parent).unwrap();
    let child = child.build();
    let signed_by_key = load(&format!("SecChallengeKey {key}\nSecChallengeDifficulty 4\n{CHALLENGE}"));
    let value = solve(&request(&signed_by_key, "192.0.2.1", None).1.unwrap());
    assert_eq!(request(&child, "192.0.2.1", Some(&value)).0, None);
}

#[test]
fn the_directives_refuse_bad_values() {
    let short = key_file(b"0123456789\n");
    for (conf, error) in [
        (format!("SecChallengeKey {short}\n"), "too short: 10 bytes"),
        ("SecChallengeKey /nonexistent/challenge.key\n".to_string(), "Not able to open file"),
        ("SecChallengeDifficulty 33\n".to_string(), "Invalid value for SecChallengeDifficulty: 33"),
        ("SecChallengeDifficulty x\n".to_string(), "Invalid value for SecChallengeDifficulty"),
        ("SecChallengeLifetime 0\n".to_string(), "Invalid value for SecChallengeLifetime: 0"),
        ("SecChallengeLifetime 99999999999\n".to_string(), "Invalid value for SecChallengeLifetime"),
        (
            "SecRule REQUEST_COOKIES:x \"@verifyChallenge x\" \"id:1,phase:1,pass\"\n".to_string(),
            "The operator @verifyChallenge takes no parameter.",
        ),
    ] {
        let mut rules = RulesBuilder::new();
        let err = rules.load(&conf).expect_err(&conf);
        let err = err.to_string();
        assert!(err.contains(error), "{conf}: {err}");
    }
}

#[test]
fn the_debug_log_says_why_a_value_failed() {
    let (mut rules, _) = crate::test_support::rules_with_log();
    rules.load(CHALLENGE).unwrap();
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = crate::transaction::Transaction::new(&ms, &rules, None);
    t.process_connection("192.0.2.1", 40000, "10.0.0.2", 443);
    t.process_uri(b"/", b"GET", b"1.1");
    t.add_request_header(b"Cookie", b"msc_pass=1.2.3");
    t.process_request_headers();
    assert!(
        crate::test_support::has_log(&t, "VerifyChallenge: not a solved challenge token"),
        "{:?}",
        crate::test_support::logs(&t)
    );
}

/// Solved values with random changes (a byte replaced, removed or added):
/// a changed value verifies only when its token is unchanged and the new
/// nonce happens to do the work too.
#[test]
fn generated_changes_of_a_solved_value() {
    use rand::{Rng as _, SeedableRng as _};
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 6, &c);
    let solved = solve(&token);
    let alphabet = b"0123456789.-_=+/aAzZ\xff\x00 ";
    for _ in 0..20_000 {
        let mut value = solved.clone().into_bytes();
        for _ in 0..rng.random_range(1..4) {
            let at = rng.random_range(0..=value.len());
            let byte = alphabet[rng.random_range(0..alphabet.len())];
            match rng.random_range(0..3) {
                0 if at < value.len() => value[at] = byte,
                1 if at < value.len() => {
                    value.remove(at);
                }
                _ => value.insert(at, byte),
            }
        }
        if verify(&k, NOW, 3600, &c, &value).is_ok() {
            let text = String::from_utf8(value).unwrap();
            assert_eq!(text.rsplit_once('.').unwrap().0, token, "{text}");
        }
    }
}

/// What a connector does for a challenge provider: the token of the page
/// is checked for the client, the pass it then issues lets the client
/// through the rules, and the lifetime is `SecChallengeLifetime`.
#[test]
fn a_pass_issued_on_a_transaction() {
    let key = key_file(&[b'p'; 32]);
    let rules = load(&format!("SecChallengeKey {key}\nSecChallengeLifetime 600\n{CHALLENGE}"));
    let token = request(&rules, "192.0.2.1", None).1.unwrap();
    let ms = ModSecurity::new();
    let transaction = |address: &str| {
        let mut t = crate::transaction::Transaction::new(&ms, &rules, None);
        t.process_connection(address, 40000, "10.0.0.2", 443);
        t.process_uri(b"/.msc/verify", b"POST", b"1.1");
        t.add_request_header(b"User-Agent", BROWSER.as_bytes());
        t.process_request_headers();
        t
    };
    let t = transaction("192.0.2.1");
    assert_eq!(t.challenge_lifetime(), 600);
    assert_eq!(t.verify_challenge_token(token.as_bytes()), Ok(()));
    assert_eq!(t.verify_challenge_token(solve(&token).as_bytes()), Err("not a challenge token"));
    assert_eq!(
        transaction("192.0.2.9").verify_challenge_token(token.as_bytes()),
        Err("the token was not issued to this client")
    );
    let pass = t.issue_challenge_pass();
    assert_eq!(request(&rules, "192.0.2.1", Some(&pass)), (None, None));
    assert_eq!(request(&rules, "192.0.2.9", Some(&pass)).0, Some(403));
}

/// A request through `rules`: `method`, `headers` (the User-Agent is the
/// browser's) and the cookie `msc_pass`; the status it was denied with,
/// `TX:challenge`, and how many rule messages were kept.
fn challenged(
    rules: &Rules,
    method: &str,
    headers: &[(&str, &str)],
    cookie: Option<&str>,
) -> (Option<u16>, Option<String>, usize) {
    let ms = ModSecurity::new();
    let mut t = crate::transaction::Transaction::new(&ms, rules, None);
    t.process_connection("192.0.2.1", 40000, "10.0.0.2", 443);
    t.process_uri(b"/login", method.as_bytes(), b"1.1");
    t.add_request_header(b"User-Agent", BROWSER.as_bytes());
    for (name, value) in headers {
        t.add_request_header(name.as_bytes(), value.as_bytes());
    }
    if let Some(cookie) = cookie {
        t.add_request_header(b"Cookie", format!("msc_pass={cookie}").as_bytes());
    }
    t.process_request_headers();
    t.process_request_body();
    let token = t.collections.tx.get(b"challenge").map(|v| String::from_utf8(v.to_vec()).unwrap());
    let messages = t.rule_messages().len();
    (t.intervention().map(|it| it.status), token, messages)
}

const NAVIGATE: &[(&str, &str)] = &[("Sec-Fetch-Mode", "navigate"), ("Accept", "*/*")];
const HTML: &[(&str, &str)] = &[("Accept", "text/html,application/xhtml+xml")];
const FETCH: &[(&str, &str)] = &[("Sec-Fetch-Mode", "cors"), ("Accept", "*/*")];

/// The `challenge` action of a rule: the page for a page load, a denial
/// for anything else, nothing for a client with a solved challenge (and
/// the rule's message is not kept: the client proved itself).
#[test]
fn the_challenge_action() {
    let key = key_file(&[b'k'; 32]);
    let rules = load(&format!(
        "SecRuleEngine On\nSecChallengeKey {key}\nSecChallengeDifficulty 4\n\
         SecRule REQUEST_URI \"@beginsWith /login\" \"id:1,phase:1,challenge,log,msg:'login'\"\n"
    ));
    let (status, token, messages) = challenged(&rules, "GET", NAVIGATE, None);
    assert_eq!((status, messages), (Some(403), 1));
    let token = token.expect("a token in TX:challenge");
    assert!(token.starts_with("1.") && token.split('.').nth(2) == Some("4"), "{token}");
    // A browser without Sec-Fetch-*, and HEAD.
    assert!(challenged(&rules, "GET", HTML, None).1.is_some());
    assert!(challenged(&rules, "HEAD", HTML, None).1.is_some());
    // Not page loads: denied, without a token.
    for (method, headers) in [("GET", FETCH), ("GET", &[][..]), ("POST", HTML), ("POST", NAVIGATE)] {
        assert_eq!(challenged(&rules, method, headers, None), (Some(403), None, 1), "{method} {headers:?}");
    }
    // Solved: nothing happens, and nothing is logged.
    let solved = solve(&token);
    for (method, headers) in [("GET", NAVIGATE), ("GET", FETCH), ("POST", HTML)] {
        assert_eq!(challenged(&rules, method, headers, Some(&solved)), (None, None, 0), "{method}");
    }
    // Not solved, or for another client: as without.
    assert_eq!(challenged(&rules, "GET", NAVIGATE, Some(&unsolved(&token))).0, Some(403));
    assert_eq!(challenged(&rules, "GET", FETCH, Some("2.1.abc")).0, Some(403));
}

/// `TX:challenge_other_requests=pass` lets the requests that are not page
/// loads through; a page load is still challenged.
#[test]
fn other_requests_can_pass() {
    let rules = load(
        "SecRuleEngine On\n\
         SecAction \"id:1,phase:1,pass,nolog,setvar:tx.challenge_other_requests=pass\"\n\
         SecAction \"id:2,phase:1,challenge\"\n",
    );
    assert_eq!(challenged(&rules, "GET", FETCH, None), (None, None, 0));
    assert_eq!(challenged(&rules, "POST", HTML, None), (None, None, 0));
    assert_eq!(challenged(&rules, "GET", NAVIGATE, None).0, Some(403));
}

/// Phase 2 works as phase 1; `block` challenges when the phase's
/// `SecDefaultAction` says so; the page is a 403 whatever `status` says,
/// a denial takes the status; `DetectionOnly` does nothing.
#[test]
fn the_challenge_action_in_its_settings() {
    let phase2 = load("SecRuleEngine On\nSecAction \"id:1,phase:2,challenge\"\n");
    assert_eq!(challenged(&phase2, "GET", NAVIGATE, None).0, Some(403));
    assert!(challenged(&phase2, "GET", NAVIGATE, None).1.is_some());

    let block = load(
        "SecRuleEngine On\nSecDefaultAction \"phase:2,log,challenge\"\n\
         SecRule REQUEST_URI \"@contains login\" \"id:1,phase:2,block\"\n",
    );
    assert!(challenged(&block, "GET", NAVIGATE, None).1.is_some());
    assert_eq!(challenged(&block, "GET", FETCH, None), (Some(403), None, 1));

    let status = load("SecRuleEngine On\nSecAction \"id:1,phase:1,status:429,challenge\"\n");
    assert_eq!(challenged(&status, "GET", NAVIGATE, None).0, Some(403));
    assert_eq!(challenged(&status, "GET", FETCH, None).0, Some(429));

    let detection = load("SecRuleEngine DetectionOnly\nSecAction \"id:1,phase:1,challenge,log\"\n");
    assert_eq!(challenged(&detection, "GET", NAVIGATE, None).0, None);
}

/// `challenge` answers the request: refused in a later phase, also for
/// `block` through `SecDefaultAction`; and its value is a level.
#[test]
fn the_challenge_action_is_for_the_request() {
    for (conf, error) in [
        (
            "SecAction \"id:1,phase:3,challenge\"\n",
            "The action challenge is for the phases of the request (1 and 2), not phase 3.",
        ),
        ("SecRule RESPONSE_BODY \"@rx x\" \"id:1,phase:4,challenge\"\n", "not phase 4"),
        ("SecDefaultAction \"phase:5,log,challenge\"\n", "not phase 5"),
        (
            "SecAction \"id:1,phase:1,challenge:always\"\n",
            "Challenge: if specified, the level must be: pow, interactive (not always)",
        ),
        ("SecAction \"id:1,phase:1,challenge:\"\n", "Expecting an action, got: challenge:"),
    ] {
        let mut rules = RulesBuilder::new();
        let err = rules.load(conf).expect_err(conf).to_string();
        assert!(err.contains(error), "{conf}: {err}");
    }
    load("SecDefaultAction \"phase:2,log,challenge\"\nSecAction \"id:1,phase:1,challenge\"\n");

    // Given to a rule of phase 3 after it was loaded: no page can be
    // shown there, denied.
    let rules = load("SecRuleEngine On\nSecAction \"id:1,phase:3,pass\"\nSecRuleUpdateActionById 1 \"challenge\"\n");
    let ms = ModSecurity::new();
    let mut t = crate::transaction::Transaction::new(&ms, &rules, None);
    t.process_connection("192.0.2.1", 40000, "10.0.0.2", 443);
    t.process_uri(b"/", b"GET", b"1.1");
    t.add_request_header(b"Accept", b"text/html");
    t.process_request_headers();
    t.process_request_body();
    t.process_response_headers(200, "HTTP/1.1");
    assert_eq!(t.intervention().map(|it| it.status), Some(403));
    assert!(t.collections.tx.get(b"challenge").is_none());
}

/// A request: its method, headers and cookie `msc_pass`.
type Request<'a> = (&'a str, &'a [(&'a str, &'a str)], Option<&'a str>);

/// `rules/challenge.conf` with `SecRuleEngine` `engine`: for each request
/// (method, headers, cookie), the status and how many lines went to the
/// server log (the message of the rule that denies is the intervention's
/// log, which the connector writes there).
fn through_challenge_conf(engine: &str, requests: &[Request<'_>]) -> Vec<(Option<u16>, usize)> {
    use std::sync::{Arc, Mutex};
    let lines = Arc::new(Mutex::new(0));
    let mut ms = ModSecurity::new();
    let sink = lines.clone();
    ms.set_server_log_cb(crate::instance::ServerLogFormat::Text, Box::new(move |_, _| *sink.lock().unwrap() += 1));
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine {engine}\nSecChallengeDifficulty 4\n")).unwrap();
    rules.load_file(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/challenge.conf"))).unwrap();
    let rules = rules.build();
    requests
        .iter()
        .map(|(method, headers, cookie)| {
            *lines.lock().unwrap() = 0;
            let mut t = crate::transaction::Transaction::new(&ms, &rules, None);
            t.process_connection("192.0.2.1", 40000, "10.0.0.2", 443);
            t.process_uri(b"/page", method.as_bytes(), b"1.1");
            t.add_request_header(b"User-Agent", BROWSER.as_bytes());
            for (name, value) in *headers {
                t.add_request_header(name.as_bytes(), value.as_bytes());
            }
            if let Some(cookie) = cookie {
                t.add_request_header(b"Cookie", format!("msc_pass={cookie}").as_bytes());
            }
            t.process_request_headers();
            let intervention = t.intervention();
            t.process_logging();
            let logged =
                *lines.lock().unwrap() + usize::from(intervention.as_ref().is_some_and(|it| !it.log.is_empty()));
            (intervention.map(|it| it.status), logged)
        })
        .collect()
}

/// `rules/challenge.conf`: the page for a page load, not logged; a logged
/// denial for anything else; nothing for a client with a solved challenge.
/// With `DetectionOnly` nothing is denied, and what would have been
/// challenged is logged, the clients with a solved challenge not.
#[test]
fn the_rules_of_the_challenge() {
    // The process's key signs (no SecChallengeKey): solve one of its tokens.
    let token = issue(&PROCESS_KEY, crate::utils::system::now(), 4, &client("192.0.2.1", BROWSER));
    let solved = solve(&token);
    let requests: &[Request<'_>] = &[
        ("GET", NAVIGATE, None),
        ("GET", FETCH, None),
        ("GET", NAVIGATE, Some(&solved)),
        ("POST", FETCH, Some(&solved)),
    ];
    assert_eq!(through_challenge_conf("On", requests), [(Some(403), 0), (Some(403), 1), (None, 0), (None, 0)]);
    // Rule 200320 logs the page load too: the 403 of 200310 does not stop
    // the rules there (as before the action).
    assert_eq!(through_challenge_conf("DetectionOnly", requests), [(None, 1), (None, 1), (None, 0), (None, 0)]);
}

/// A page load with a cookie `msc_pass` (or none) through `rules`, on a
/// connector that offers an interactive challenge or not: the status,
/// `TX:challenge_level`, and the lines of the server log.
fn at_level(rules: &Rules, offered: bool, cookie: Option<&str>) -> (Option<u16>, Option<String>, Vec<String>) {
    use std::sync::{Arc, Mutex};
    let lines = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let sink = lines.clone();
    ms.set_server_log_cb(
        crate::instance::ServerLogFormat::Text,
        Box::new(move |_, entry| {
            if let crate::instance::ServerLogEntry::Text(line) = entry {
                sink.lock().unwrap().push(line.to_string());
            }
        }),
    );
    let mut t = crate::transaction::Transaction::new(&ms, rules, None);
    if offered {
        t.offer_interactive_challenge();
    }
    t.process_connection("192.0.2.1", 40000, "10.0.0.2", 443);
    t.process_uri(b"/", b"GET", b"1.1");
    t.add_request_header(b"User-Agent", BROWSER.as_bytes());
    t.add_request_header(b"Accept", b"text/html");
    if let Some(cookie) = cookie {
        t.add_request_header(b"Cookie", format!("msc_pass={cookie}").as_bytes());
    }
    t.process_request_headers();
    let level = t.collections.tx.get(b"challenge_level").map(|v| String::from_utf8(v.to_vec()).unwrap());
    let status = t.intervention().map(|it| it.status);
    let lines = lines.lock().unwrap().clone();
    (status, level, lines)
}

/// The levels: a pass (interactive) does for both, a solved token (a
/// proof of work) for `challenge:pow` only; `challenge` without one asks
/// for what the connector offers; the page says which.
#[test]
fn the_levels_of_a_challenge() {
    let key = [b'L'; 32];
    let conf = |action: &str| {
        load(&format!(
            "SecRuleEngine On\nSecChallengeKey {}\nSecChallengeDifficulty 4\nSecAction \"id:1,phase:1,{action}\"\n",
            key_file(&key)
        ))
    };
    let (pow, interactive, plain) = (conf("challenge:pow"), conf("challenge:Interactive"), conf("challenge"));
    let c = client("192.0.2.1", BROWSER);
    let now = crate::utils::system::now();
    let solved = solve(&issue(&keys(&key), now, 4, &c));
    let pass = issue_pass(&keys(&key), now, &c);
    let page = |level: &str| (Some(403), Some(level.to_string()));
    let through = (None, None);
    let run = |rules: &Rules, offered, cookie| {
        let (status, level, _) = at_level(rules, offered, cookie);
        (status, level)
    };

    for offered in [false, true] {
        assert_eq!(run(&pow, offered, None), page("pow"));
        assert_eq!(run(&pow, offered, Some(&solved)), through);
        assert_eq!(run(&pow, offered, Some(&pass)), through);
    }
    assert_eq!(run(&interactive, true, None), page("interactive"));
    assert_eq!(run(&interactive, true, Some(&solved)), page("interactive"));
    assert_eq!(run(&interactive, true, Some(&pass)), through);
    // Without a level: the connector's.
    assert_eq!(run(&plain, false, None), page("pow"));
    assert_eq!(run(&plain, false, Some(&solved)), through);
    assert_eq!(run(&plain, true, None), page("interactive"));
    assert_eq!(run(&plain, true, Some(&solved)), page("interactive"));
    assert_eq!(run(&plain, true, Some(&pass)), through);
    // Two cookies: the best counts.
    let both = format!("{solved}; msc_pass={pass}");
    assert_eq!(run(&interactive, true, Some(&both)), through);
}

/// An interactive challenge where the connector offers none: the page,
/// and the server log says that no client can pass it. A pass (from a
/// server that has a provider, with the same key) still does.
#[test]
fn an_interactive_challenge_nobody_offers() {
    let key = [b'N'; 32];
    let rules = load(&format!(
        "SecRuleEngine On\nSecChallengeKey {}\nSecAction \"id:1,phase:1,challenge:interactive\"\n",
        key_file(&key)
    ));
    let (status, level, lines) = at_level(&rules, false, None);
    assert_eq!((status, level.as_deref()), (Some(403), Some("interactive")));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("there is no challenge provider here"), "{}", lines[0]);
    // Not when it is offered.
    assert!(at_level(&rules, true, None).2.is_empty());
    let pass = issue_pass(&keys(&key), crate::utils::system::now(), &client("192.0.2.1", BROWSER));
    assert_eq!(at_level(&rules, false, Some(&pass)).0, None);
}

/// With `DetectionOnly`, a rule that asks for more than the client passed
/// is logged, one it passed is not.
#[test]
fn the_levels_in_detection_only() {
    let key = [b'D'; 32];
    let rules = load(&format!(
        "SecRuleEngine DetectionOnly\nSecChallengeKey {}\nSecChallengeDifficulty 4\n\
         SecAction \"id:1,phase:1,challenge:pow,log,msg:'pow'\"\n\
         SecAction \"id:2,phase:1,challenge:interactive,log,msg:'interactive'\"\n",
        key_file(&key)
    ));
    let solved = solve(&issue(&keys(&key), crate::utils::system::now(), 4, &client("192.0.2.1", BROWSER)));
    let (status, _, lines) = at_level(&rules, true, Some(&solved));
    assert_eq!(status, None);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("[msg \"interactive\"]"), "{}", lines[0]);
}
