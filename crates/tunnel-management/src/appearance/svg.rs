//! 允许静态 SVG 图形和局部引用，拒绝可执行节点和跨文档资源。

use roxmltree::{Document, ParsingOptions};

const SVG: &str = "http://www.w3.org/2000/svg";
const XLINK: &str = "http://www.w3.org/1999/xlink";
const XML: &str = "http://www.w3.org/XML/1998/namespace";

pub(super) fn valid(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    if text.contains("<!DOCTYPE") {
        return false;
    }
    let options = ParsingOptions {
        nodes_limit: 4096,
        ..Default::default()
    };
    let Ok(document) = Document::parse_with_options(text, options) else {
        return false;
    };
    let root = document.root_element();
    if !root.has_tag_name((SVG, "svg")) {
        return false;
    }
    document.descendants().all(|node| {
        if node.is_pi() {
            return false;
        }
        if !node.is_element() {
            return true;
        }
        let tag = node.tag_name();
        tag.namespace() == Some(SVG)
            && static_element(tag.name())
            && node.ancestors().take(34).count() < 34
            && node.attributes().all(|attr| {
                static_attribute(tag.name(), attr.namespace(), attr.name(), attr.value())
            })
    })
}

fn static_element(name: &str) -> bool {
    matches!(
        name,
        "svg"
            | "g"
            | "defs"
            | "symbol"
            | "use"
            | "path"
            | "rect"
            | "circle"
            | "ellipse"
            | "line"
            | "polyline"
            | "polygon"
            | "clipPath"
            | "mask"
            | "linearGradient"
            | "radialGradient"
            | "stop"
            | "pattern"
            | "marker"
            | "title"
            | "desc"
            | "text"
            | "tspan"
            | "textPath"
    )
}

fn static_attribute(tag: &str, namespace: Option<&str>, name: &str, value: &str) -> bool {
    if name == "href" {
        return matches!(namespace, None | Some(XLINK))
            && matches!(
                tag,
                "use" | "linearGradient" | "radialGradient" | "pattern" | "textPath"
            )
            && local_reference(value);
    }
    if namespace.is_some() {
        return namespace == Some(XML) && matches!(name, "lang" | "space");
    }
    if name == "style" {
        return value.split(';').all(|declaration| {
            let declaration = declaration.trim();
            declaration.is_empty()
                || declaration
                    .split_once(':')
                    .is_some_and(|(property, value)| {
                        paint_property(property.trim()) && static_paint(value)
                    })
        });
    }
    if paint_property(name) {
        return static_paint(value);
    }
    matches!(
        name,
        "id" | "class"
            | "role"
            | "aria-label"
            | "aria-hidden"
            | "aria-labelledby"
            | "aria-describedby"
            | "version"
            | "viewBox"
            | "preserveAspectRatio"
            | "width"
            | "height"
            | "x"
            | "y"
            | "x1"
            | "x2"
            | "y1"
            | "y2"
            | "cx"
            | "cy"
            | "r"
            | "rx"
            | "ry"
            | "fx"
            | "fy"
            | "fr"
            | "d"
            | "points"
            | "pathLength"
            | "transform"
            | "gradientUnits"
            | "gradientTransform"
            | "spreadMethod"
            | "offset"
            | "clipPathUnits"
            | "maskUnits"
            | "maskContentUnits"
            | "patternUnits"
            | "patternContentUnits"
            | "patternTransform"
            | "dx"
            | "dy"
            | "rotate"
            | "textLength"
            | "lengthAdjust"
            | "startOffset"
            | "markerWidth"
            | "markerHeight"
            | "markerUnits"
            | "refX"
            | "refY"
            | "orient"
    )
}

fn paint_property(name: &str) -> bool {
    matches!(
        name,
        "fill"
            | "fill-rule"
            | "fill-opacity"
            | "stroke"
            | "stroke-width"
            | "stroke-opacity"
            | "stroke-linecap"
            | "stroke-linejoin"
            | "stroke-miterlimit"
            | "stroke-dasharray"
            | "stroke-dashoffset"
            | "opacity"
            | "color"
            | "stop-color"
            | "stop-opacity"
            | "vector-effect"
            | "clip-rule"
            | "clip-path"
            | "mask"
            | "mask-type"
            | "marker"
            | "marker-start"
            | "marker-mid"
            | "marker-end"
            | "display"
            | "visibility"
            | "overflow"
            | "paint-order"
            | "shape-rendering"
            | "color-interpolation"
            | "font-family"
            | "font-size"
            | "font-style"
            | "font-weight"
            | "text-anchor"
            | "dominant-baseline"
            | "alignment-baseline"
            | "letter-spacing"
            | "word-spacing"
            | "text-decoration"
    )
}

fn static_paint(value: &str) -> bool {
    let value = value.trim();
    if value.contains(['\\', '@', '\0']) || value.contains("/*") {
        return false;
    }
    if let Some((function, arguments)) = value.split_once('(') {
        let Some(arguments) = arguments.strip_suffix(')') else {
            return false;
        };
        if function.eq_ignore_ascii_case("url") {
            return local_reference(arguments.trim().trim_matches(['\'', '"']));
        }
        return matches!(
            function.to_ascii_lowercase().as_str(),
            "rgb" | "rgba" | "hsl" | "hsla" | "hwb" | "lab" | "lch" | "oklab" | "oklch" | "color"
        ) && !arguments.contains(['(', ')']);
    }
    !value.contains(')')
}

fn local_reference(value: &str) -> bool {
    value.strip_prefix('#').is_some_and(|id| {
        !id.is_empty()
            && id.chars().all(|character| {
                character.is_alphanumeric() || matches!(character, '-' | '_' | ':' | '.')
            })
    })
}
