//! The phases of a transaction ([`Phase`]), in which rules run.

/// A stage of an HTTP exchange at which the rules inspect what is known
/// so far. A connector must go through every phase, even when its server
/// does not tell some of them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The very first information that ModSecurity can inspect, right
    /// after a connection is established.
    Connection = 0,
    /// Happens just after the server has the full request URI.
    Uri = 1,
    /// The server has all the request headers (before the body).
    RequestHeaders = 2,
    /// Request body inspection.
    RequestBody = 3,
    /// Just before the response headers are delivered.
    ResponseHeaders = 4,
    /// Response body inspection.
    ResponseBody = 5,
    /// Logging; no disruptive action can happen here.
    Logging = 6,
}

impl Phase {
    /// Every phase, in order.
    pub const ALL: [Phase; NUMBER_OF_PHASES] = [
        Phase::Connection,
        Phase::Uri,
        Phase::RequestHeaders,
        Phase::RequestBody,
        Phase::ResponseHeaders,
        Phase::ResponseBody,
        Phase::Logging,
    ];

    /// The position of the phase in per-phase tables.
    pub(crate) fn index(self) -> usize {
        self as usize
    }

    /// The number rules and logs know the phase by (`phase:2`); 0 for the
    /// two that precede the request headers.
    pub fn number(self) -> u8 {
        match self {
            Phase::Connection | Phase::Uri => 0,
            Phase::RequestHeaders => 1,
            Phase::RequestBody => 2,
            Phase::ResponseHeaders => 3,
            Phase::ResponseBody => 4,
            Phase::Logging => 5,
        }
    }
}

/// The number of phases ([`Phase::ALL`]).
pub const NUMBER_OF_PHASES: usize = 7;
