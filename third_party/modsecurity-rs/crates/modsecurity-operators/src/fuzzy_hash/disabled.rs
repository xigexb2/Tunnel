//! The operator of a build without the `ssdeep` feature: there is none.

use crate::{Context, Operator, Param, Resources};

#[derive(Debug)]
pub enum FuzzyHash {}

impl FuzzyHash {
    /// Fails: there is no such operator.
    pub fn new(_param: Param, _config_file: &str, _resources: &dyn Resources) -> Result<Self, String> {
        Err("@fuzzyHash: SSDEEP support was not enabled during the compilation.".to_string())
    }
}

impl Operator for FuzzyHash {
    fn name(&self) -> &'static str {
        match *self {}
    }

    fn evaluate(&self, _cx: &mut dyn Context, _input: &[u8]) -> bool {
        match *self {}
    }
}
