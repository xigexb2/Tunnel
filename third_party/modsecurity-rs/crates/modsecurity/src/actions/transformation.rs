//! The transformation action (`t:xxx`): a transformation of the
//! `modsecurity-transformations` crate, or a Lua script
//! (`t:lua:script.lua`), as an action of a rule.

pub use modsecurity_transformations::Transformation as TransformationKind;
use modsecurity_transformations::{Buffers, Classes, Context};

use crate::lua::LuaTransformation;
use crate::transaction::Transaction;
use crate::utils::system::find_resource;

/// A transformation (`t:xxx`) of a rule: it rewrites the value of a
/// target before the operator is given it.
#[derive(Debug, Clone)]
pub struct Transformation {
    /// The name as written in the rule (e.g. `t:lowerCase`), which the
    /// debug log and the transformation paths print.
    name: Box<str>,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    BuiltIn(TransformationKind),
    /// A script: `main(value)` returns the new value.
    Lua(LuaTransformation),
}

impl Transformation {
    pub fn new(kind: TransformationKind, name: &str) -> Self {
        Transformation { name: name.into(), kind: Kind::BuiltIn(kind) }
    }

    /// The transformation `name` (`lowercase`, `urlDecodeUni`, ..., in any
    /// case), as `t:<name>`; `None` when there is none of that name.
    pub fn named(name: &str) -> Option<Self> {
        Some(Transformation::new(TransformationKind::from_name(name)?, &format!("t:{name}")))
    }

    /// The transformation of the Lua script `script` (`t:lua:<script>`),
    /// named `name` as the rule wrote it. The script is looked for as
    /// `exec` looks for its own, and must define `main`.
    pub fn lua(script: &str, name: &str) -> Result<Self, String> {
        Self::lua_with_config(script, name, "")
    }

    /// 按规则文件所在目录解析 Lua 转换脚本的相对路径。
    pub fn lua_with_config(script: &str, name: &str, config: &str) -> Result<Self, String> {
        let lookup = find_resource(script, config);
        let Some(script) = lookup.path.filter(|_| !script.is_empty()) else {
            return Err(format!("t:lua: Script not found: {}", lookup.looked_at));
        };
        let lua = LuaTransformation::load(&script).map_err(|e| format!("t:lua: {}", e))?;
        Ok(Transformation { name: name.into(), kind: Kind::Lua(lua) })
    }

    pub fn is_none(&self) -> bool {
        matches!(self.kind, Kind::BuiltIn(TransformationKind::None))
    }

    /// Whether the transformation gives back unchanged every value whose
    /// bytes are of these kinds. A script is not looked into.
    pub(crate) fn leaves_unchanged(&self, value: Classes) -> bool {
        matches!(self.kind, Kind::BuiltIn(kind) if kind.leaves_unchanged(value))
    }

    /// Whether the transformation gives a plain value for a plain value.
    pub(crate) fn keeps_plain(&self) -> bool {
        matches!(self.kind, Kind::BuiltIn(kind) if kind.keeps_plain())
    }

    /// Transforms `value`, with the `context` of `t` and the space of
    /// `buffers`. A script that fails leaves the value as it is, and says
    /// so in the debug log of `t`.
    pub(crate) fn apply(
        &self,
        value: &mut Vec<u8>,
        buffers: &mut Buffers,
        context: &Context<'_>,
        t: Option<&Transaction<'_>>,
    ) {
        match &self.kind {
            Kind::BuiltIn(kind) => kind.apply(value, buffers, context),
            Kind::Lua(lua) => {
                if let (Err(error), Some(t)) = (lua.apply(value), t) {
                    crate::ms_dbg!(t, 2, "Failed to execute lua script: {}", error);
                }
            }
        }
    }

    /// Transforms `value` in place. Only `urlDecodeUni` uses the
    /// transaction: for the map of
    /// `SecUnicodeMapFile`, when one is set with a code page (without a
    /// transaction no map is used).
    pub fn transform(&self, value: &mut Vec<u8>, t: Option<&Transaction<'_>>) {
        self.apply(value, &mut Buffers::default(), &t.map(Self::context).unwrap_or_default(), t);
    }

    /// What the transformations of a transaction use besides the value:
    /// the map of `SecUnicodeMapFile`, when one is set with a code page.
    pub(crate) fn context<'t>(t: &'t Transaction<'_>) -> Context<'t> {
        let config = t.rules.properties.unicode_map.as_ref().filter(|config| config.code_page > 0);
        Context { unicode_map: config.map(|config| &*config.map) }
    }
}

impl Transformation {
    /// The name as written in the rule (`t:lowercase`): what the debug log
    /// and a transformation path print.
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::rules_set::properties::{ConfigUnicodeMap, UnicodeMap};
    use std::sync::Arc;

    #[test]
    fn names() {
        let named = |name| Transformation::named(name).unwrap();
        assert_eq!(named("trimLeft").name(), "t:trimLeft");
        assert!(matches!(named("TRIMLEFT").kind, Kind::BuiltIn(TransformationKind::TrimLeft)));
        assert!(Transformation::named("trimLeftX").is_none());
        assert!(named("none").is_none());
        let mut v = b"aB".to_vec();
        named("uppercase").transform(&mut v, None);
        assert_eq!(v, b"AB");
    }

    /// `t:sha256` (not in the original ModSecurity) in a rule: the value
    /// becomes the 32 bytes of its digest, which `t:hexEncode` writes in
    /// hexadecimal. The name is read in any case, as every other.
    #[test]
    fn sha256_in_a_rule() {
        const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for name in ["sha256", "SHA256"] {
            let conf = format!(
                "SecRuleEngine On\n\
                 SecRule ARGS:a \"@streq {ABC}\" \"id:1,phase:1,deny,status:403,t:none,t:{name},t:hexEncode\"\n\
                 SecRule ARGS:b \"@eq 32\" \"id:2,phase:1,deny,status:402,t:none,t:{name},t:length\""
            );
            assert_eq!(crate::test_support::status_of(&conf, "/?a=abc"), Some(403), "{name}");
            assert_eq!(crate::test_support::status_of(&conf, "/?a=abd"), None, "{name}");
            assert_eq!(crate::test_support::status_of(&conf, "/?b="), Some(402), "{name}");
        }
    }

    #[test]
    fn url_decode_uni_uses_the_configured_map() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        let mut table = UnicodeMap::default();
        table.set(0x0391, b'A');
        let map = Arc::new(table);
        rules.properties.unicode_map = Some(ConfigUnicodeMap { code_page: 20127, map: map.clone() });
        let tfn = Transformation::named("urlDecodeUni").unwrap();
        {
            let rules = rules.build();
            let t = Transaction::new(&ms, &rules, None);
            let mut v = b"%u0391".to_vec();
            tfn.transform(&mut v, Some(&t));
            assert_eq!(v, b"A");
            // Without a transaction no map is used.
            let mut v = b"%u0391".to_vec();
            tfn.transform(&mut v, None);
            assert_eq!(v, b"\x91");
        }

        // Without a code page the map is ignored.
        let mut rules = RulesBuilder::new();
        rules.properties.unicode_map = Some(ConfigUnicodeMap { code_page: 0, map });
        let rules = rules.build();
        let t = Transaction::new(&ms, &rules, None);
        let mut v = b"%u0391".to_vec();
        tfn.transform(&mut v, Some(&t));
        assert_eq!(v, b"\x91");
    }
}
