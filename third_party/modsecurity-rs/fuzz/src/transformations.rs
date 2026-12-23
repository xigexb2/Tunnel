//! Values through every transformation: the input is the value.
//!
//! Besides not panicking, each transformation must keep what it says of
//! itself, which the engine relies on to skip work
//! (`modsecurity_transformations::Classes`):
//!
//! - one that says it leaves a value of these kinds of bytes unchanged
//!   (`leaves_unchanged`) gives the value back as it was;
//! - one that says it keeps a plain value plain (`keeps_plain`) does;
//! - `t:length` gives the length.
//!
//! Each is run without a unicode map and with one (`t:urlDecodeUni`).

use std::sync::LazyLock;

use modsecurity_transformations::{Buffers, Classes, Context, Transformation, UnicodeMap};

/// A map with an entry that is in the map file of the regression tests
/// (`%u0391` is `A`), and one that gives a byte that is not ASCII.
static MAP: LazyLock<UnicodeMap> = LazyLock::new(|| {
    let mut map = UnicodeMap::default();
    map.set(0x0391, b'A');
    map.set(0x00e9, 0xe9);
    map
});

pub fn run(value: &[u8]) {
    let classes = Classes::of(value);
    let mut transformed = Vec::with_capacity(value.len());
    // Shared by all: what one leaves in it must not change the next one.
    let mut buffers = Buffers::default();
    for &t in Transformation::ALL {
        for context in [Context::default(), Context { unicode_map: Some(&MAP) }] {
            transformed.clear();
            transformed.extend_from_slice(value);
            t.apply(&mut transformed, &mut buffers, &context);
            let name = t.name();
            if t.leaves_unchanged(classes) {
                assert_eq!(transformed, value, "t:{name} changed a value it says it leaves unchanged");
            }
            if classes.is_plain() && t.keeps_plain() {
                assert!(Classes::of(&transformed).is_plain(), "t:{name} of a plain value is not plain");
            }
            if t == Transformation::Length {
                assert_eq!(transformed, value.len().to_string().as_bytes());
            }
        }
    }
}
