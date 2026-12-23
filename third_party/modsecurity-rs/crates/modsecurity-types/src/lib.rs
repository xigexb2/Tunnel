//! The values ModSecurity resolves variables to, shared by the engine and
//! the collection backends: [`VariableValue`] (collection, key, value and
//! where in the request it was found, [`VariableOrigin`]). Also the debug
//! log interface every crate writes through: [`DebugSink`] and the
//! [`ms_dbg`] macro.

#![forbid(unsafe_code)]

pub mod debug;
pub mod variable_origin;
pub mod variable_value;

pub use debug::DebugSink;
pub use variable_origin::VariableOrigin;
pub use variable_value::VariableValue;
