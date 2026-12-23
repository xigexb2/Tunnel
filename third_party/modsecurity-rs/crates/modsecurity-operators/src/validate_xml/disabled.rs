//! The operators of a build without the `libxml2` feature: there is nothing
//! to validate with, so nothing is valid.

use crate::{Context, Operator, Param, Resources};

/// Matches, and says why.
fn not_validated(cx: &dyn Context, name: &str) -> bool {
    crate::ms_dbg!(cx, 2, "Operator: {} is not implemented or malfunctioning.", name);
    true
}

#[derive(Debug)]
pub struct ValidateDTD(Param);

impl ValidateDTD {
    /// The file is not looked for.
    pub fn new(param: Param, _file: &str, _resources: &dyn Resources) -> Result<Self, String> {
        Ok(ValidateDTD(param))
    }
}

impl Operator for ValidateDTD {
    fn name(&self) -> &'static str {
        "ValidateDTD"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.0)
    }

    fn evaluate(&self, cx: &mut dyn Context, _input: &[u8]) -> bool {
        not_validated(cx, self.name())
    }
}

#[derive(Debug)]
pub struct ValidateSchema(Param);

impl ValidateSchema {
    /// The file is not looked for.
    pub fn new(param: Param, _file: &str, _resources: &dyn Resources) -> Result<Self, String> {
        Ok(ValidateSchema(param))
    }
}

impl Operator for ValidateSchema {
    fn name(&self) -> &'static str {
        "ValidateSchema"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.0)
    }

    fn evaluate(&self, cx: &mut dyn Context, _input: &[u8]) -> bool {
        not_validated(cx, self.name())
    }
}
