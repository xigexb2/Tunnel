//! The challenge providers: what the page posts, the `siteverify` request,
//! and the check of its answer.

use super::*;

#[test]
fn providers_by_name() {
    for provider in [Provider::Turnstile, Provider::HCaptcha, Provider::Recaptcha] {
        assert_eq!(Provider::from_name(provider.name()), Some(provider));
        assert!(provider.verify_url().starts_with("https://"), "{provider:?}");
    }
    assert_eq!(Provider::from_name("Turnstile"), None);
    assert_eq!(Provider::from_name("captcha"), None);
    assert!(Provider::Turnstile.echoes_data());
    assert!(!Provider::HCaptcha.echoes_data() && !Provider::Recaptcha.echoes_data());
}

#[test]
fn the_test_secrets_of_the_providers() {
    for secret in [
        "1x0000000000000000000000000000000AA",
        "2x0000000000000000000000000000000AA",
        "3x0000000000000000000000000000000AA",
    ] {
        assert!(Provider::Turnstile.is_test_secret(secret.as_bytes()), "{secret}");
        assert!(!Provider::HCaptcha.is_test_secret(secret.as_bytes()), "{secret}");
    }
    assert!(Provider::HCaptcha.is_test_secret(b"0x0000000000000000000000000000000000000000"));
    assert!(Provider::Recaptcha.is_test_secret(b"6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"));
    assert!(!Provider::Turnstile.is_test_secret(b"6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"));
    // Real secrets, and near misses, are not.
    for secret in [
        &b"0x4AAAAAAAexampleexampleexample00000"[..],
        b"1x0000000000000000000000000000000AB",
        b"1x0000000000000000000000000000000AA\n",
        b"",
    ] {
        assert!(!Provider::Turnstile.is_test_secret(secret));
    }
}

const TOKEN: &str = "1.1765700000.18.M-h89syp_0m2HqA096Df_w";

#[test]
fn the_answer_of_the_page() {
    let answer = Answer::parse(format!("token={TOKEN}&response=0.abc-DEF_123").as_bytes()).unwrap();
    assert_eq!(answer, Answer { token: TOKEN.to_string(), response: "0.abc-DEF_123".to_string() });
    assert_eq!(answer.echoed_data(), "1_1765700000_18_M-h89syp_0m2HqA096Df_w");

    // Percent-encoded, in another order, with fields that are not read.
    let answer = Answer::parse(b"x=1&response=P1%5FeyJ0&&token=1%2E2").unwrap();
    assert_eq!(answer, Answer { token: "1.2".to_string(), response: "P1_eyJ0".to_string() });

    let long = "a".repeat(4097);
    for (body, error) in [
        ("", "the token or the answer is missing"),
        ("token=1", "the token or the answer is missing"),
        ("response=1", "the token or the answer is missing"),
        ("token=1&response=2&token=1", "a field is given twice"),
        ("token=&response=2", "a value is not a token"),
        ("token&response=2", "a value is not a token"),
        ("token=1&response=a+b", "a value is not a token"),
        ("token=1&response=a%20b", "a value is not a token"),
        ("token=1&response=%3Cscript%3E", "a value is not a token"),
        ("token=1&response=%4", "a value is not a token"),
        ("token=1&response=%zz", "a value is not a token"),
        ("token=1&response=%C3%A9", "a value is not a token"),
        (&format!("token=1&response={long}"), "a value is not a token"),
    ] {
        assert_eq!(Answer::parse(body.as_bytes()), Err(error), "{body}");
    }
    assert!(Answer::parse(format!("token=1&response={}", "a".repeat(4096)).as_bytes()).is_ok());
}

#[test]
fn the_siteverify_request() {
    assert_eq!(
        request_body(b"0x4AAA+/=_secret", "0.abc-_.~", "2001:db8::1"),
        "secret=0x4AAA%2B%2F%3D_secret&response=0.abc-_.~&remoteip=2001%3Adb8%3A%3A1"
    );
}

#[test]
fn verdicts() {
    // Turnstile, as its documentation shows it.
    let verdict = Verdict::parse(
        br#"{"success":true,"challenge_ts":"2022-02-28T15:14:30.096Z","hostname":"example.com",
            "error-codes":[],"action":"login","cdata":"sessionid-123456789",
            "metadata":{"ephemeral_id":"x:9f2b"}}"#,
    )
    .unwrap();
    assert_eq!(
        verdict,
        Verdict {
            success: true,
            hostname: Some("example.com".to_string()),
            data: Some("sessionid-123456789".to_string()),
            error_codes: Vec::new()
        }
    );
    // hCaptcha and reCAPTCHA refusing an answer.
    let refused =
        Verdict::parse(br#"{"success":false,"error-codes":["invalid-input-response","timeout-or-duplicate"]}"#)
            .unwrap();
    assert!(!refused.success);
    assert_eq!(refused.error_codes, ["invalid-input-response", "timeout-or-duplicate"]);

    for body in [&b""[..], b"<html>", b"{}", br#"{"success":"true"}"#, b"[true]"] {
        assert!(Verdict::parse(body).is_err(), "{}", String::from_utf8_lossy(body));
    }
}

#[test]
fn checks_of_a_verdict() {
    let good = Verdict {
        success: true,
        hostname: Some("Shop.Example.com".to_string()),
        data: Some("1_2_3".to_string()),
        error_codes: Vec::new(),
    };
    for host in ["shop.example.com", "shop.example.com:8443", "SHOP.example.com"] {
        assert_eq!(good.check(host, Some("1_2_3"), true), Ok(()), "{host}");
    }
    assert_eq!(good.check("shop.example.com", None, true), Ok(()));
    assert_eq!(
        good.check("example.com", None, true),
        Err("the answer is for another site (Shop.Example.com)".to_string())
    );
    assert_eq!(good.check("example.com", None, false), Ok(()));
    assert_eq!(
        good.check("shop.example.com", Some("1_2_4"), true),
        Err("the answer is for another challenge".to_string())
    );

    let no_host = Verdict { hostname: None, ..good.clone() };
    assert_eq!(
        no_host.check("shop.example.com", None, true),
        Err("the provider did not say for which site the answer is".to_string())
    );
    assert_eq!(no_host.check("shop.example.com", None, false), Ok(()));
    let no_data = Verdict { data: None, ..good.clone() };
    assert_eq!(
        no_data.check("shop.example.com", Some("1_2_3"), true),
        Err("the answer is for another challenge".to_string())
    );

    let refused = Verdict { success: false, error_codes: vec!["timeout-or-duplicate".to_string()], ..good.clone() };
    assert_eq!(
        refused.check("shop.example.com", Some("1_2_3"), true),
        Err("the provider refused the answer: timeout-or-duplicate".to_string())
    );
    let refused = Verdict { success: false, ..Verdict::default() };
    assert_eq!(refused.check("x", None, false), Err("the provider refused the answer".to_string()));
}

#[test]
fn hosts_without_their_port() {
    for (host, name) in [
        ("example.com", "example.com"),
        ("example.com:8443", "example.com"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("192.0.2.1:80", "192.0.2.1"),
        ("example.com:", "example.com"),
    ] {
        assert_eq!(host_without_port(host), name, "{host}");
    }
}

/// A `siteverify` call posts the form, without ModSecurity's headers, and
/// reads the verdict; a server error is no verdict.
#[cfg(feature = "https-client")]
#[test]
fn a_siteverify_call() {
    use crate::utils::https_client::test_server::serve_once;

    let (url, server) = serve_once("200 OK", br#"{"success":true,"hostname":"example.com"}"#.to_vec());
    let verifier = Verifier::new(&url, Duration::from_secs(5));
    let verdict = verifier.verify(b"s3cret", "0.answer", "192.0.2.1").unwrap();
    assert!(verdict.success);
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    let lower = request.to_ascii_lowercase();
    assert!(lower.starts_with("post /rules.conf http/1.1\r\n"), "{request}");
    assert!(lower.contains("content-type: application/x-www-form-urlencoded\r\n"), "{request}");
    assert!(!lower.contains("modsec-"), "{request}");
    assert!(request.ends_with("\r\n\r\nsecret=s3cret&response=0.answer&remoteip=192.0.2.1"), "{request}");

    let (url, server) = serve_once("503 Service Unavailable", b"busy".to_vec());
    let error = Verifier::new(&url, Duration::from_secs(5)).verify(b"s", "r", "192.0.2.1").unwrap_err();
    assert!(error.contains("503"), "{error}");
    server.join().unwrap();

    let (url, server) = serve_once("200 OK", b"<html>".to_vec());
    let error = Verifier::new(&url, Duration::from_secs(5)).verify(b"s", "r", "192.0.2.1").unwrap_err();
    assert!(error.contains("not JSON"), "{error}");
    server.join().unwrap();
}
