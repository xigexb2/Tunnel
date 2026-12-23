//! The `@containsWord` operator: matches when the parameter occurs in the
//! input as a whole word, not next to an ASCII letter.

use crate::needle::Needle;
use crate::{Context, Operator, Param};

#[derive(Debug)]
pub struct ContainsWord {
    param: Param,
    needle: Needle,
}

impl ContainsWord {
    pub fn new(param: Param) -> Self {
        ContainsWord { needle: Needle::new(&param), param }
    }

    /// Whether a word can end at `neighbour`, the byte next to it: the
    /// end of the input, or a byte that is not an ASCII letter.
    fn borders_word(neighbour: Option<&u8>) -> bool {
        neighbour.is_none_or(|b| !b.is_ascii_alphabetic())
    }
}

impl Operator for ContainsWord {
    fn name(&self) -> &'static str {
        "ContainsWord"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let param_target = cx.param(&self.param);

        if param_target.is_empty() {
            return true;
        }
        if input == &*param_target {
            return true;
        }

        let mut pos = self.needle.find(&param_target, input);
        while let Some(p) = pos {
            let before = p.checked_sub(1).and_then(|i| input.get(i));
            let after = input.get(p + param_target.len());
            if Self::borders_word(before) && Self::borders_word(after) {
                cx.offset(p, param_target.len());
                return true;
            }
            pos = self.needle.find_from(&param_target, input, p + 1);
        }

        false
    }
}
