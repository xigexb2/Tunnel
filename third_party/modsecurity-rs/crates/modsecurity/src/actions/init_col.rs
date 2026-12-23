//! `initcol:ip=%{REMOTE_ADDR}` — selects the record (key) of a persistent
//! collection for this transaction.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::collection::Persistent;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct InitCol {
    collection: Persistent,
    pub string: RunTimeString,
}

impl InitCol {
    /// `initcol:<collection>=<z>`; `z` is the key to select.
    pub fn new(collection: &str, z: RunTimeString) -> Result<Self, String> {
        // SESSION and USER are initialised by `setsid` and `setuid`.
        let collection = match Persistent::parse(collection.as_bytes()) {
            Some(c @ (Persistent::Ip | Persistent::Global | Persistent::Resource)) => c,
            _ => {
                return Err("Something wrong with initcol: collection must be `ip', `global' or `resource'".to_string());
            }
        };
        Ok(InitCol { collection, string: z })
    }
}

impl Action for InitCol {
    fn name(&self) -> &'static str {
        "initcol"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let collection_name = cx.expand(&self.string);
        cx.init_collection(self.collection, collection_name);
        crate::ms_dbg!(
            cx,
            5,
            "Collection `{}' initialized with value: {}",
            self.collection.name().to_ascii_lowercase(),
            String::from_utf8_lossy(cx.collection_key(self.collection))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The collection is named in any case, as in `setvar` and the rule
    /// targets. (`initcol` used to know only lowercase names.)
    #[test]
    fn collection_names_ignore_case() {
        let z = || RunTimeString::from_text("x");
        for (name, collection) in [("ip", Persistent::Ip), ("IP", Persistent::Ip), ("Global", Persistent::Global)] {
            assert_eq!(InitCol::new(name, z()).unwrap().collection, collection, "{name}");
        }
        for name in ["session", "USER", "tx"] {
            assert!(InitCol::new(name, z()).unwrap_err().contains("collection must be"), "{name}");
        }
    }
}
