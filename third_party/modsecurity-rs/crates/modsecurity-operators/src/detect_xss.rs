//! The `@detectXSS` operator: detects cross-site scripting with
//! libinjection.

use crate::libinjection_adapter::{Detection, XssDetector, detect_xss, loggable_input};
use crate::{Context, Operator};

#[derive(Debug)]
pub struct DetectXSS {
    detect: XssDetector,
    /// The detector is libinjection's, and not one a test put in its
    /// place: what is known of libinjection's holds.
    is_libinjection: bool,
}

impl Default for DetectXSS {
    fn default() -> Self {
        Self::new()
    }
}

impl DetectXSS {
    /// The operator, detecting with libinjection.
    pub fn new() -> Self {
        DetectXSS { detect: detect_xss, is_libinjection: true }
    }

    /// The operator, detecting with `detect`.
    pub fn with_detector(detect: XssDetector) -> Self {
        DetectXSS { detect, is_libinjection: false }
    }
}

impl Operator for DetectXSS {
    fn name(&self) -> &'static str {
        "DetectXSS"
    }

    /// libinjection finds nothing in a value of letters and digits only:
    /// it has no `<` and no `=`, without which the detector finds nothing
    /// (`nothing_is_found_without_a_tag_or_an_attribute_value` in the
    /// libinjection crate).
    fn never_matches_plain(&self) -> bool {
        self.is_libinjection
    }

    fn resolve_match_message(&self, _param: &[u8], _key: &[u8], _value: &[u8]) -> Vec<u8> {
        b"detected XSS using libinjection.".to_vec()
    }
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let detection = (self.detect)(input);

        match detection {
            Detection::Attack(found) => {
                crate::ms_dbg!(cx, 5, "detected XSS using libinjection: {}.", found);
                if cx.captures() {
                    cx.set_capture(0, input);
                    crate::ms_dbg!(cx, 7, "Added DetectXSS match TX.0: {}", String::from_utf8_lossy(input));
                }
            }
            Detection::ParserError => {
                crate::ms_dbg!(
                    cx,
                    4,
                    "libinjection parser error during XSS analysis ({}); treating as match (fail-safe). Input: {}",
                    detection.as_str(),
                    loggable_input(input)
                );
                if cx.captures() {
                    cx.set_capture(0, input);
                    crate::ms_dbg!(cx, 7, "Added DetectXSS error input TX.0: {}", String::from_utf8_lossy(input));
                }
            }
            Detection::Clean => {
                crate::ms_dbg!(cx, 9, "libinjection was not able to find any XSS in: {}", loggable_input(input));
            }
        }

        detection.is_malicious()
    }
}
