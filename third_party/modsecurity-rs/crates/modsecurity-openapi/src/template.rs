//! Path templates the router cannot hold: those with more than one
//! parameter in a segment, such as `/files/{name}.{ext}`.
//!
//! OpenAPI 3.0.4, Path Templating: "Each template expression in the path
//! MUST correspond to a path parameter", and nothing limits a segment to
//! one. Such a segment can split more than one way (`a.b.c` is `a` + `b.c`
//! or `a.b` + `c`), and the specification does not say which split is
//! meant; a request that splits more than one way is ambiguous, and the
//! caller refuses it.

/// A path template with a segment of several parameters, matched segment by
/// segment.
pub struct Template {
    segments: Vec<Vec<Piece>>,
}

enum Piece {
    Literal(String),
    Param(String),
}

/// How a request path matches a [`Template`].
pub enum Captures<'t, 'p> {
    None,
    /// One way: the parameters' names and values, in template order.
    One(Vec<(&'t str, &'p str)>),
    /// More than one way, or more work than [`STEPS`] to tell.
    Ambiguous,
}

/// The steps a request path may take to be matched against one template.
/// Splitting a segment is a search; this bounds it.
const STEPS: usize = 10_000;

impl Template {
    /// The template, when a segment of it has more than one parameter;
    /// an error for one with two parameters side by side (`{a}{b}`), which
    /// no request could split.
    pub fn several_in_a_segment(template: &str) -> Option<Result<Self, String>> {
        if !template.split('/').any(|segment| segment.matches('{').count() > 1) {
            return None;
        }
        Some(template.split('/').skip(1).map(pieces).collect::<Result<_, _>>().map(|segments| Template { segments }))
    }

    /// How `path` (without a trailing `/`) matches the template.
    pub fn captures<'t, 'p>(&'t self, path: &'p str) -> Captures<'t, 'p> {
        let segments: Vec<&str> = path.split('/').skip(1).collect();
        if segments.len() != self.segments.len() {
            return Captures::None;
        }
        let mut params = Vec::new();
        let mut steps = STEPS;
        for (pieces, segment) in self.segments.iter().zip(segments) {
            let mut found = Vec::new();
            if split(pieces, segment, &mut Vec::new(), &mut found, &mut steps).is_err() || found.len() > 1 {
                return Captures::Ambiguous;
            }
            match found.pop() {
                Some(mut captured) => params.append(&mut captured),
                None => return Captures::None,
            }
        }
        Captures::One(params)
    }
}

/// The pieces of one template segment.
fn pieces(segment: &str) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut rest = segment;
    while let Some(open) = rest.find('{') {
        let close = rest[open..].find('}').map(|c| open + c).ok_or("a '{' is not closed")?;
        if open > 0 {
            pieces.push(Piece::Literal(rest[..open].to_string()));
        } else if matches!(pieces.last(), Some(Piece::Param(_))) {
            return Err("two parameters with nothing between them".to_string());
        }
        pieces.push(Piece::Param(rest[open + 1..close].to_string()));
        rest = &rest[close + 1..];
    }
    if !rest.is_empty() {
        pieces.push(Piece::Literal(rest.to_string()));
    }
    Ok(pieces)
}

/// Every way (up to two) `text` splits into `pieces`: a parameter takes one
/// character or more, and ends where the literal after it is found.
fn split<'t, 'p>(
    pieces: &'t [Piece],
    text: &'p str,
    taken: &mut Vec<(&'t str, &'p str)>,
    found: &mut Vec<Vec<(&'t str, &'p str)>>,
    steps: &mut usize,
) -> Result<(), ()> {
    *steps = steps.checked_sub(1).ok_or(())?;
    if found.len() > 1 {
        return Ok(());
    }
    match pieces {
        [] => {
            if text.is_empty() {
                found.push(taken.clone());
            }
            Ok(())
        }
        [Piece::Literal(literal), rest @ ..] => match text.strip_prefix(literal.as_str()) {
            Some(text) => split(rest, text, taken, found, steps),
            None => Ok(()),
        },
        [Piece::Param(name), rest @ ..] => {
            let ends: Vec<usize> = match rest.first() {
                None => vec![text.len()],
                Some(Piece::Literal(literal)) => text.match_indices(literal.as_str()).map(|(i, _)| i).collect(),
                Some(Piece::Param(_)) => unreachable!("refused when the template is read"),
            };
            for end in ends.into_iter().filter(|&end| end > 0) {
                taken.push((name, &text[..end]));
                split(rest, &text[end..], taken, found, steps)?;
                taken.pop();
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captures(template: &str, path: &str) -> Option<Vec<(String, String)>> {
        let template = Template::several_in_a_segment(template).unwrap().unwrap();
        match template.captures(path) {
            Captures::None => Some(Vec::new()),
            Captures::One(params) => Some(params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()),
            Captures::Ambiguous => None,
        }
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn several_parameters_in_a_segment() {
        assert!(Template::several_in_a_segment("/files/{name}").is_none());
        assert!(Template::several_in_a_segment("/files/{name}.json").is_none());
        assert!(matches!(Template::several_in_a_segment("/files/{a}{b}"), Some(Err(_))));

        let t = "/files/{name}.{ext}";
        assert_eq!(captures(t, "/files/report.pdf"), Some(pairs(&[("name", "report"), ("ext", "pdf")])));
        assert_eq!(captures(t, "/files/report"), Some(Vec::new()));
        assert_eq!(captures(t, "/files/.pdf"), Some(Vec::new()));
        assert_eq!(captures(t, "/files/a.b/c"), Some(Vec::new()));
        // Two splits: ambiguous.
        assert_eq!(captures(t, "/files/a.b.c"), None);

        let t = "/v{major}.{minor}/items/{id}";
        assert_eq!(captures(t, "/v1.2/items/7"), Some(pairs(&[("major", "1"), ("minor", "2"), ("id", "7")])));
        assert_eq!(captures(t, "/x1.2/items/7"), Some(Vec::new()));
    }

    /// A long segment that splits no way ends within the step budget,
    /// refused as ambiguous rather than searched without end.
    #[test]
    fn the_search_is_bounded() {
        let t = "/f/{a}.{b}.{c}x";
        let path = format!("/f/{}", ".".repeat(5000));
        assert_eq!(captures(t, &path), None);
        let path = format!("/f/a.b.c{}", "y".repeat(5000));
        assert_eq!(captures(t, &path), Some(Vec::new()));
    }
}
