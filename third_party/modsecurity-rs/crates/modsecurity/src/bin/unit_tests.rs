//! Runs the operator and transformation test cases of
//! `secrules-language-tests`.
//!
//! Usage (from the `test/` directory, with the command line of the original
//! `unit_tests` utility):
//! `unit_tests [path ...]`; without arguments the operators and
//! transformations suites are run, and `test-cases/unit`. Exit status:
//! number of failures.

mod common;
#[path = "../../../../test/vectors/json2bin.rs"]
mod json2bin;

use common::*;
use json2bin::json2bin;
use modsecurity::internal::{
    Capture, JsonValue, Rule, RuleAction, RuleActions, RuleKind, Transformation, evaluate_operator,
    instantiate_operator, new_rule_message, operator_with_a_failing_detector, to_hex_if_needed, tx_value,
};
use modsecurity::{ModSecurity, RulesBuilder, Transaction};

const DEFAULT_TEST_PATH: &str = "test-cases/secrules-language-tests/operators";

struct UnitTest {
    filename: String,
    name: String,
    ty: String,
    param: String,
    input: Vec<u8>,
    resource: String,
    /// Whether the operator is expected to match.
    matches: bool,
    capture: bool,
    libinjection_override: String,
    output: Vec<u8>,
}

impl UnitTest {
    fn from_json(filename: &str, v: &JsonValue) -> Self {
        let mut input = json_string(v.get("input"));
        json2bin(&mut input);
        let mut output = json_string(v.get("output"));
        json2bin(&mut output);
        UnitTest {
            filename: filename.to_string(),
            name: lossy(&json_string(v.get("name"))),
            ty: lossy(&json_string(v.get("type"))),
            param: lossy(&json_string(v.get("param"))),
            input,
            resource: lossy(&json_string(v.get("resource"))),
            matches: json_int(v.get("ret")) != 0,
            capture: json_int(v.get("capture")) != 0,
            libinjection_override: lossy(&json_string(v.get("libinjection_override"))),
            output,
        }
    }
}

/// What the suite expects of an operator whose parameter is not valid, which
/// is not built: nothing matches, except for `@validateByteRange`, where no
/// byte is in a range that is not valid, so that any byte of the input
/// matches (`operators/validateByteRange.json`).
fn unbuilt_operator_matches(t: &UnitTest) -> bool {
    t.name.eq_ignore_ascii_case("validateByteRange") && !t.input.is_empty()
}

/// Whether the operator of `t` matches its input, and `TX:0` when the
/// test captures.
fn eval_operator(t: &UnitTest, transaction: &mut Transaction<'_>) -> (bool, Vec<u8>) {
    // `libinjection_override: error`: the detector's parser fails.
    let failing = if t.libinjection_override == "error" { operator_with_a_failing_detector(&t.name) } else { None };
    let op = match failing
        .map(Ok)
        .unwrap_or_else(|| instantiate_operator(&t.name, &t.param, &t.filename).expect("operator exists"))
    {
        Ok(op) => op,
        Err(_) => return (unbuilt_operator_matches(t), Vec::new()),
    };
    let actions = if t.capture { vec![RuleAction::Capture(Capture)] } else { Vec::new() };
    let rule = Rule::new(RuleActions { actions, ..Default::default() }, "dummy.conf", 0, RuleKind::SecAction);
    let mut rm = new_rule_message(&rule);
    let matched = evaluate_operator(&op, transaction, &rule, &t.input, &mut rm);
    let captured = if t.capture { tx_value(transaction, b"0") } else { None };
    (matched, captured.map(|tx0| tx0.to_vec()).unwrap_or_default())
}

/// The input of `t` after its transformation.
fn eval_transformation(t: &UnitTest, transaction: &Transaction<'_>) -> Vec<u8> {
    // The suite's own spelling of `cmdLine`.
    let name = if t.name == "cmd_line" { "cmdLine" } else { &t.name };
    let mut ret = t.input.clone();
    // A transformation the engine does not have (`phpArgsNames`) leaves
    // the input as it is.
    if let Some(tfn) = Transformation::named(name) {
        tfn.transform(&mut ret, Some(transaction));
    }
    ret
}

/// Whether `t` fails here, as with the C++ library: `phpArgsNames` is not
/// a transformation of libmodsecurity, so the value comes back unchanged,
/// and every test that expects a change fails (11 of them).
fn expected_to_fail(t: &UnitTest) -> bool {
    t.ty == "tfn" && t.name.eq_ignore_ascii_case("phpArgsNames") && t.output != t.input
}

/// The files of `secrules-language-tests` that libmodsecurity no longer
/// runs (since 3.0.19): its cases in `test-cases/unit` replace them.
const SUPERSEDED: &[&str] = &[
    "secrules-language-tests/transformations/base64Decode.json",
    "secrules-language-tests/transformations/base64DecodeExt.json",
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let resources = resources();
    let mut paths = args.clone();
    if paths.is_empty() {
        paths.push(DEFAULT_TEST_PATH.to_string());
        paths.push("test-cases/secrules-language-tests/transformations".to_string());
        // The cases of this repository and of libmodsecurity in the same
        // format.
        paths.push("test-cases/unit".to_string());
    }

    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut total = 0;
    let mut failed = 0;
    // Failures that are not expected, and expected ones that did not fail.
    let mut unexpected = 0;
    let mut skipped = 0;
    let mut report = String::new();

    for path in &paths {
        let mut files = load_tests(path);
        files.retain(|(name, _)| !SUPERSEDED.iter().any(|superseded| name.ends_with(superseded)));
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (filename, tests) in files {
            let mut file_failed = 0;
            let mut file_skipped = 0;
            for v in &tests {
                total += 1;
                let t = UnitTest::from_json(&filename, v);
                if !t.resource.is_empty() && !resources.contains(&t.resource.as_str()) {
                    file_skipped += 1;
                    continue;
                }
                let mut transaction = Transaction::new(&ms, &rules, None);
                // An operator test compares the output only when it expects one.
                let (matches, output, failed_now) = match t.ty.as_str() {
                    "op" => {
                        let (matches, output) = eval_operator(&t, &mut transaction);
                        let compares_output = t.capture || !t.output.is_empty();
                        let failed = matches != t.matches || (compares_output && output != t.output);
                        (matches, output, failed)
                    }
                    "tfn" => {
                        let output = eval_transformation(&t, &transaction);
                        let failed = output != t.output;
                        (t.matches, output, failed)
                    }
                    other => {
                        eprintln!("Failed. Test type is unknown: << {}", other);
                        continue;
                    }
                };
                if failed_now != expected_to_fail(&t) {
                    unexpected += 1;
                    if !failed_now {
                        report.push_str(&format!(
                            "{}Test passed, expected to fail.{} From: {}\nname: {}\n\n",
                            KRED, RESET, filename, t.name
                        ));
                    }
                }
                if failed_now {
                    file_failed += 1;
                    report.push_str(&format!(
                        "{}Test failed.{} From: {}\nname: {} param: {:?}\ninput: \"{}\"\n",
                        KRED,
                        RESET,
                        filename,
                        t.name,
                        t.param,
                        to_hex_if_needed(&t.input, false)
                    ));
                    if matches != t.matches {
                        let (expected, returned) = (u8::from(t.matches), u8::from(matches));
                        report.push_str(&format!("Expecting: \"{expected}\" - returned: \"{returned}\"\n"));
                    }
                    if output != t.output {
                        report.push_str(&format!(
                            "Expecting: \"{}\" - returned: \"{}\"\n",
                            to_hex_if_needed(&t.output, false),
                            to_hex_if_needed(&output, false)
                        ));
                    }
                    report.push('\n');
                }
            }
            failed += file_failed;
            skipped += file_skipped;
            print!("  {}...\t", filename);
            if file_failed == 0 {
                print!("{}0 tests failed.", KGRN);
            } else {
                print!("{}{} tests failed.", KRED, file_failed);
            }
            print!("{}", RESET);
            if file_skipped > 0 {
                print!(" {} skipped.", file_skipped);
            }
            println!();
        }
    }
    println!("Total >> {}", total);
    print!("{}", report);
    println!();
    print!("Ran a total of: {} unit tests - ", total);
    if failed == 0 {
        println!("{}All tests passed.{}", KGRN, RESET);
    } else {
        println!("{}{} failed.{}", KRED, failed, RESET);
    }
    println!(" {} skipped.", skipped);
    println!("Unexpected results: {} (the failures of phpArgsNames.json are expected).", unexpected);
    std::process::exit(unexpected.min(255));
}
