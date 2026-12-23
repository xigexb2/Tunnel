//! Where a variable value was found in the request.

/// Where a value was found in the original request; the logs write it
/// `v<offset>,<length>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VariableOrigin {
    pub offset: usize,
    pub length: usize,
}
