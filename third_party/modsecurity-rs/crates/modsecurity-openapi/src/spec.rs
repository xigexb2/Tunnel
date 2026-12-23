use std::collections::HashMap;
use std::sync::Arc;

use jsonschema::{Draft, Registry, Validator};
use matchit::Router;
use mime::Mime;
use serde_json::{Value, json};

use super::coerce::resolve_pointer;
use super::content_type::media_type_matches;
use super::dialect;
use super::error::{SpecError, Unmatched};
use super::template::{Captures, Template};

/// URI under which the OpenAPI document is registered with the schema
/// engine, so every `#/components/...` reference resolves against it.
const SPEC_URI: &str = "urn:openapi-validator:spec";

/// Pre-compiled OpenAPI spec optimized for per-request validation.
pub struct CompiledSpec {
    /// The path prefixes of the servers of every operation, each once,
    /// longest first (`""`, the root, last). A request path is matched
    /// under each prefix it starts with, in turn.
    servers: Vec<String>,
    routes: Vec<CompiledRoute>,
    /// Radix-tree router from request path to an index in `routes`.
    router: Router<usize>,
    /// The templates the router cannot hold (several parameters in a
    /// segment), with their index in `routes`.
    templates: Vec<(Template, usize)>,
    /// Normalized path template to an index in `routes`.
    by_template: HashMap<String, usize>,
    /// The OpenAPI document after dialect rewrites, used to follow `$ref`s at
    /// request time (e.g. to learn a parameter's declared type).
    document: Arc<Value>,
}

impl std::fmt::Debug for CompiledSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledSpec").field("servers", &self.servers).finish_non_exhaustive()
    }
}

/// Everything compiled for a single OpenAPI path template.
pub struct CompiledRoute {
    /// The original OpenAPI path template, e.g. `/users/{id}`.
    pub template: String,
    /// Operations keyed by uppercase HTTP method.
    pub operations: HashMap<String, CompiledOperation>,
}

pub struct CompiledOperation {
    pub path_params: Vec<CompiledParam>,
    pub query_params: Vec<CompiledParam>,
    pub header_params: Vec<CompiledParam>,
    pub cookie_params: Vec<CompiledParam>,
    pub request_body: Option<CompiledRequestBody>,
    /// The path prefixes of the servers the operation is served at (see
    /// [`server_paths`]): the operation's `servers`, or else its Path
    /// Item's, or else the document's (3.0.4: each "will be overridden"
    /// by the one below it).
    pub servers: Vec<String>,
}

/// Where a parameter is carried in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamLocation {
    Path,
    Query,
    Header,
    Cookie,
}

/// OpenAPI parameter serialization style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamStyle {
    Form,
    Simple,
    Label,
    Matrix,
    SpaceDelimited,
    PipeDelimited,
    DeepObject,
}

impl ParamStyle {
    /// OpenAPI 3.0.4, Parameter Object, `explode`: "When style is "form",
    /// the default value is true. For all other styles, the default value
    /// is false."
    pub fn default_explode(self) -> bool {
        self == Self::Form
    }

    fn parse(name: Option<&str>, location: ParamLocation) -> Result<Self, SpecError> {
        Ok(match name {
            None => match location {
                ParamLocation::Query | ParamLocation::Cookie => Self::Form,
                ParamLocation::Path | ParamLocation::Header => Self::Simple,
            },
            Some("form") => Self::Form,
            Some("simple") => Self::Simple,
            Some("label") => Self::Label,
            Some("matrix") => Self::Matrix,
            Some("spaceDelimited") => Self::SpaceDelimited,
            Some("pipeDelimited") => Self::PipeDelimited,
            Some("deepObject") => Self::DeepObject,
            Some(other) => {
                return Err(SpecError::Parse(format!("unknown parameter style '{other}'")));
            }
        })
    }
}

pub struct CompiledParam {
    pub name: String,
    pub location: ParamLocation,
    pub required: bool,
    pub style: ParamStyle,
    /// The `explode` flag, or its default for the style when the document
    /// omits it ([`ParamStyle::default_explode`]).
    pub explode: bool,
    /// `allowEmptyValue`, which only a query parameter has: an empty value
    /// is the parameter not sent.
    pub allow_empty_value: bool,
    /// The media type of `content`, when the parameter has one instead of
    /// `schema`: its value is a document of that type (JSON, or else
    /// text), not a serialization by `style`.
    pub content_type: Option<Mime>,
    /// The parameter's schema as written in the document (may be a `$ref`),
    /// used to coerce the raw string value into the declared type.
    pub schema: Option<Value>,
    pub schema_validator: Option<Validator>,
}

pub struct CompiledRequestBody {
    pub required: bool,
    /// Media types accepted by this body, sorted by media type.
    pub content: Vec<CompiledMediaType>,
}

impl CompiledRequestBody {
    /// The media types declared in the spec for this body.
    pub fn media_types(&self) -> impl Iterator<Item = &Mime> {
        self.content.iter().map(|m| &m.media_type)
    }

    /// Find the most specific declared media type that accepts `actual`:
    /// an exact type before `type/*` before `*/*`. The comparison is
    /// case-insensitive.
    pub fn find_media_type(&self, actual: &Mime) -> Option<&CompiledMediaType> {
        self.content.iter().filter(|m| media_type_matches(&m.media_type, actual)).max_by_key(|m| {
            let star = |name: mime::Name<'_>| name == mime::STAR;
            match (star(m.media_type.type_()), star(m.media_type.subtype())) {
                (false, false) => 2,
                (false, true) => 1,
                _ => 0,
            }
        })
    }
}

pub struct CompiledMediaType {
    /// Media type as declared in the spec, e.g. `application/json` or
    /// `application/*`.
    pub media_type: Mime,
    /// The body schema as written in the document (may be a `$ref`). Form and
    /// XML decoders use it to map fields and coerce scalar values.
    pub schema: Option<Value>,
    pub schema_validator: Option<Validator>,
    /// The media type's `encoding` object, if any (form bodies only).
    pub encoding: Option<Value>,
}

/// Why [`CompiledSpec::find`] found no operation.
#[derive(Debug, PartialEq)]
pub enum Miss {
    Unmatched(Unmatched),
    /// Two templates match the path, or one more than one way.
    Ambiguous,
}

/// Result of matching a request path against the compiled spec.
pub struct MatchedRoute<'s, 'p> {
    /// The OpenAPI path template that matched.
    pub template: &'s str,
    /// Captured path parameter names (from the template) and values (from
    /// the request path), in template order.
    pub params: Vec<(&'s str, &'p str)>,
    route: &'s CompiledRoute,
}

impl CompiledRoute {
    /// Look up the operation for an HTTP method on this route.
    ///
    /// A HEAD request falls back to the GET operation when the spec does not
    /// declare HEAD, since servers answer HEAD from the GET handler.
    pub fn operation(&self, method: &str) -> Result<&CompiledOperation, Unmatched> {
        let method_upper = method.to_ascii_uppercase();
        self.operations
            .get(&method_upper)
            .or_else(|| (method_upper == "HEAD").then(|| self.operations.get("GET")).flatten())
            .ok_or_else(|| {
                let mut allowed: Vec<String> = self.operations.keys().cloned().collect();
                allowed.sort_unstable();
                Unmatched::Method { allowed }
            })
    }
}

impl<'s> MatchedRoute<'s, '_> {
    /// Look up the operation for an HTTP method on this route.
    pub fn check_method(&self, method: &str) -> Result<&'s CompiledOperation, Unmatched> {
        self.route.operation(method)
    }
}

impl CompiledSpec {
    /// Parse an OpenAPI 3.0.x or 3.1.x document from JSON text and compile it.
    pub fn from_json(json: &str) -> Result<Self, SpecError> {
        let doc = super::value::from_str(json).map_err(|e| SpecError::Parse(e.to_string()))?;
        compile_document(doc)
    }

    /// Parse an OpenAPI 3.0.x or 3.1.x document from YAML text and compile it.
    /// How the YAML is read: [`super::yaml::parse`].
    pub fn from_yaml(yaml: &str) -> Result<Self, SpecError> {
        compile_document(super::yaml::parse(yaml)?)
    }

    /// The path prefixes of the servers, longest first.
    #[cfg(test)]
    pub fn server_prefixes(&self) -> &[String] {
        &self.servers
    }

    /// The OpenAPI document after dialect rewrites.
    pub fn document(&self) -> &Value {
        &self.document
    }

    /// Find the route and the operation of a request.
    ///
    /// The path must already be percent-decoded and must not contain the
    /// query string. It is matched under each server prefix it starts with,
    /// longest first, and the first operation for `method` served at that
    /// prefix is the request's. A trailing slash is ignored, so `/users/`
    /// matches `/users`.
    ///
    /// A concrete path (no parameter) wins over templates (3.0.4: "concrete
    /// (non-templated) paths would be matched before their templated
    /// counterparts"). A path that two templates match, or one template
    /// more than one way, is [`Miss::Ambiguous`] ("In case of ambiguous
    /// matching, it's up to the tooling to decide which one to use").
    pub fn find<'s, 'p>(
        &'s self,
        method: &str,
        request_path: &'p str,
    ) -> Result<(MatchedRoute<'s, 'p>, &'s CompiledOperation), Miss> {
        let mut unmatched = Unmatched::Path;
        for server in &self.servers {
            let Some(rest) = strip_server(request_path, server) else { continue };
            let Some((route, params)) = self.route(normalize_path(rest))? else { continue };
            let route = &self.routes[route];
            let served = |op: &CompiledOperation| op.servers.contains(server);
            if let Ok(op) = route.operation(method)
                && served(op)
            {
                return Ok((MatchedRoute { template: route.template.as_str(), params, route }, op));
            }
            let mut allowed: Vec<String> =
                route.operations.iter().filter(|(_, op)| served(op)).map(|(method, _)| method.clone()).collect();
            if !allowed.is_empty() && unmatched == Unmatched::Path {
                allowed.sort_unstable();
                unmatched = Unmatched::Method { allowed };
            }
        }
        Err(Miss::Unmatched(unmatched))
    }

    /// The route of a path (after its server prefix), with its parameters.
    #[allow(clippy::type_complexity)]
    fn route<'s, 'p>(&'s self, path: &'p str) -> Result<Option<(usize, Vec<(&'s str, &'p str)>)>, Miss> {
        let mut found = None;
        if let Ok(m) = self.router.at(path) {
            if m.params.is_empty() {
                return Ok(Some((*m.value, Vec::new())));
            }
            found = Some((*m.value, m.params.iter().collect()));
        }
        for (template, index) in &self.templates {
            match template.captures(path) {
                Captures::None => {}
                Captures::One(params) if found.is_none() => found = Some((*index, params)),
                Captures::One(_) | Captures::Ambiguous => return Err(Miss::Ambiguous),
            }
        }
        Ok(found)
    }

    /// The route of a request path under any server prefix, whatever the
    /// method.
    #[cfg(test)]
    pub fn match_route<'s, 'p>(&'s self, request_path: &'p str) -> Option<MatchedRoute<'s, 'p>> {
        self.servers.iter().find_map(|server| {
            let (route, params) = self.route(normalize_path(strip_server(request_path, server)?)).ok()??;
            let route = &self.routes[route];
            Some(MatchedRoute { template: route.template.as_str(), params, route })
        })
    }

    /// The operation declared for `method` on the path `template`, as
    /// returned in [`MatchedRoute::template`].
    pub fn operation(&self, template: &str, method: &str) -> Option<&CompiledOperation> {
        let route = &self.routes[*self.by_template.get(normalize_path(template))?];
        route.operation(method).ok()
    }
}

/// How many paths one server URL may stand for, its variables' values
/// multiplied.
const MAX_SERVER_PATHS: usize = 1024;

/// The path prefixes at which a list of Server Objects serves the
/// document's paths, or `None` when the list is absent or empty (OpenAPI
/// 3.0.4: "If the `servers` field is not provided, or is an empty array,
/// the default value would be a Server Object with a `url` value of `/`";
/// on a Path Item or an Operation, the servers above apply).
///
/// A prefix is the path of a URL, without its trailing `/`: `""` for a URL
/// with no path, which serves at the root. A variable takes its `default`
/// and each value of its `enum`.
fn server_paths(servers: Option<&Value>) -> Result<Option<Vec<String>>, SpecError> {
    let Some(servers) = servers.and_then(Value::as_array).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut paths: Vec<String> = Vec::new();
    for server in servers {
        let url = server
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse("server object has no 'url'".to_string()))?;
        for url in expand_server_variables(url, server.get("variables"))? {
            let path = url_path(&url)?;
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    Ok(Some(paths))
}

/// Every URL a server URL template stands for. OpenAPI 3.0.4, Server
/// Variable Object: `default` is "REQUIRED. The default value to use for
/// substitution, which SHALL be sent if an alternate value is _not_
/// supplied", and `enum` is "An enumeration of string values to be used if
/// the substitution options are from a limited set". A variable without
/// `enum` takes its `default` only: the document says nothing of other
/// values a deployment would answer at.
fn expand_server_variables(url: &str, variables: Option<&Value>) -> Result<Vec<String>, SpecError> {
    let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, variable) in variables.and_then(Value::as_object).into_iter().flatten() {
        let default = variable
            .get("default")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse(format!("server variable '{name}' has no default")))?;
        let mut taken = vec![default];
        for value in variable.get("enum").and_then(Value::as_array).into_iter().flatten() {
            let value = value.as_str().ok_or_else(|| {
                SpecError::Parse(format!("server variable '{name}' has an enum value that is not a string"))
            })?;
            if !taken.contains(&value) {
                taken.push(value);
            }
        }
        values.insert(name, taken);
    }

    let mut urls = vec![String::new()];
    let mut rest = url;
    while let Some(open) = rest.find('{') {
        let close = rest[open..]
            .find('}')
            .map(|c| open + c)
            .ok_or_else(|| SpecError::Parse(format!("server url '{url}' has a '{{' that is not closed")))?;
        let name = &rest[open + 1..close];
        let taken = values.get(name).ok_or_else(|| {
            SpecError::Parse(format!("server url '{url}' names the variable '{name}', which it does not declare"))
        })?;
        let literal = &rest[..open];
        urls = urls.iter().flat_map(|u| taken.iter().map(move |v| format!("{u}{literal}{v}"))).collect();
        if urls.len() > MAX_SERVER_PATHS {
            return Err(SpecError::Parse(format!(
                "server url '{url}' stands for more than {MAX_SERVER_PATHS} URLs with its variables' values"
            )));
        }
        rest = &rest[close + 1..];
    }
    for u in &mut urls {
        u.push_str(rest);
    }
    Ok(urls)
}

/// The path of a server URL, without its trailing `/`. An absolute URL's
/// path follows its authority; a relative one ("MAY be relative, to
/// indicate that the host location is relative to the location where the
/// document containing the Server Object is being served") is taken from
/// the root, since the engine reads the document from a file and has no
/// location to resolve it against: `v1` and `./v1` are `/v1`.
fn url_path(url: &str) -> Result<String, SpecError> {
    let url = &url[..url.find(['?', '#']).unwrap_or(url.len())];
    let after_authority = |rest: &str| rest.find('/').map_or("", |i| &rest[i..]).to_string();
    let path = if let Some(i) = url.find("://") {
        after_authority(&url[i + 3..])
    } else if let Some(rest) = url.strip_prefix("//") {
        after_authority(rest)
    } else {
        let relative = url.trim_start_matches("./");
        if relative.starts_with('/') { relative.to_string() } else { format!("/{relative}") }
    };
    if path.split('/').any(|segment| segment == "..") {
        return Err(SpecError::Parse(format!(
            "server url '{url}' climbs with '..', which cannot be resolved without the document's location"
        )));
    }
    Ok(path.trim_end_matches('/').to_string())
}

/// The rest of `request_path` after the server prefix `server`, when it
/// starts with it at a segment boundary.
fn strip_server<'p>(request_path: &'p str, server: &str) -> Option<&'p str> {
    let rest = request_path.strip_prefix(server)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

/// Strip trailing slashes so templates and request paths compare consistently.
fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

// ---------------------------------------------------------------------------
// Document navigation
// ---------------------------------------------------------------------------

/// Escape a key for use in a JSON pointer (RFC 6901).
fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Percent-encode a JSON pointer for use as a URI fragment (RFC 3986), so
/// characters such as `{` in path templates do not break the reference.
fn fragment_encode(pointer: &str) -> String {
    const KEEP: &[u8] = b"-._~!$&'()*+,;=:@/?";
    let mut out = String::with_capacity(pointer.len());
    for byte in pointer.bytes() {
        if byte.is_ascii_alphanumeric() || KEEP.contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

struct Document {
    root: Arc<Value>,
    registry: Registry<'static>,
}

impl Document {
    fn node(&self) -> (String, &Value) {
        (String::new(), &self.root)
    }

    /// Child of `parent` under `key`, with its pointer.
    fn child<'v>(&self, parent_pointer: &str, parent: &'v Value, key: &str) -> Option<(String, &'v Value)> {
        let value = parent.get(key)?;
        Some((format!("{parent_pointer}/{}", escape_pointer_token(key)), value))
    }

    /// Follow a `$ref` (if present) to its target, returning the target's
    /// pointer.
    fn deref<'a>(&'a self, pointer: String, value: &'a Value) -> Result<(String, &'a Value), SpecError> {
        let mut current = (pointer, value);
        for _ in 0..32 {
            let Some(reference) = current.1.get("$ref").and_then(Value::as_str) else {
                return Ok(current);
            };
            let target = resolve_pointer(&self.root, reference)
                .ok_or_else(|| SpecError::RefResolution(reference.to_string()))?;
            current = (reference.trim_start_matches('#').to_string(), target);
        }
        Err(SpecError::RefResolution(format!("reference chain too deep at {}", current.0)))
    }

    /// Compile the schema at `pointer` into a validator.
    fn compile_schema(&self, pointer: &str) -> Result<Validator, SpecError> {
        let schema = json!({ "$ref": format!("{SPEC_URI}#{}", fragment_encode(pointer)) });
        jsonschema::options()
            .with_draft(Draft::Draft202012)
            .with_keyword("format", super::format::keyword)
            .with_registry(&self.registry)
            .build(&schema)
            .map_err(|e| SpecError::SchemaCompile(format!("at {pointer}: {e}")))
    }
}

const METHODS: [&str; 8] = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

fn compile_document(mut doc: Value) -> Result<CompiledSpec, SpecError> {
    if !doc.is_object() {
        return Err(SpecError::Parse("OpenAPI document must be a JSON object".to_string()));
    }
    let version = doc
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or_else(|| SpecError::Parse("missing 'openapi' version field".to_string()))?
        .to_string();
    if !version.starts_with("3.") {
        return Err(SpecError::Parse(format!(
            "unsupported OpenAPI version '{version}'; only 3.0.x and 3.1.x are supported"
        )));
    }

    let root_servers = server_paths(doc.get("servers"))?.unwrap_or_else(|| vec![String::new()]);

    let openapi_30 = dialect::is_openapi_30(&version);
    if openapi_30 {
        dialect::apply_openapi_30(&mut doc)?;
    }
    dialect::strip_read_only_required(&mut doc);

    let registry = Registry::new()
        .add(SPEC_URI, doc.clone())
        .map_err(|e| SpecError::SchemaCompile(e.to_string()))?
        .prepare()
        .map_err(|e| SpecError::SchemaCompile(e.to_string()))?;
    let document = Document { root: Arc::new(doc), registry };

    // Routes keyed by normalized template, so `/users` and `/users/` merge
    // into one route instead of colliding in the router.
    let mut routes: Vec<(String, CompiledRoute)> = Vec::new();
    let (root_pointer, root) = document.node();
    let Some((paths_pointer, paths)) = document.child(&root_pointer, root, "paths") else {
        return Ok(CompiledSpec {
            servers: Vec::new(),
            routes: Vec::new(),
            router: Router::new(),
            templates: Vec::new(),
            by_template: HashMap::new(),
            document: document.root,
        });
    };
    let Some(paths) = paths.as_object() else {
        return Err(SpecError::Parse("'paths' must be an object".to_string()));
    };

    for (path_template, item) in paths {
        let item_pointer = format!("{paths_pointer}/{}", escape_pointer_token(path_template));
        let (item_pointer, item) = document.deref(item_pointer, item)?;

        let path_level_params = collect_params(&document, &item_pointer, item)?;
        let item_servers = server_paths(item.get("servers"))?.unwrap_or_else(|| root_servers.clone());

        let mut operations = HashMap::new();
        for method in METHODS {
            let Some((op_pointer, op)) = document.child(&item_pointer, item, method) else {
                continue;
            };
            if !op.is_object() {
                continue;
            }

            // Operation-level parameters override path-level ones by
            // name+location.
            let mut merged = path_level_params.clone();
            for param in collect_params(&document, &op_pointer, op)? {
                if let Some(existing) = merged.iter_mut().find(|p| p.name == param.name && p.location == param.location)
                {
                    *existing = param;
                } else {
                    merged.push(param);
                }
            }

            let mut path_params = Vec::new();
            let mut query_params = Vec::new();
            let mut header_params = Vec::new();
            let mut cookie_params = Vec::new();
            for param in &merged {
                if param.location == "header" && is_ignored_header(&param.name) {
                    continue;
                }
                let compiled = compile_param(&document, param)?;
                match compiled.location {
                    ParamLocation::Path => path_params.push(compiled),
                    ParamLocation::Query => query_params.push(compiled),
                    ParamLocation::Header => header_params.push(compiled),
                    ParamLocation::Cookie => cookie_params.push(compiled),
                }
            }

            // OpenAPI 3.0.4, Operation Object, `requestBody`: "In other cases
            // where the HTTP spec is vague (such as GET, HEAD and DELETE),
            // `requestBody` SHALL be ignored by consumers." (3.1.1 permits
            // it: "does not have well-defined semantics and SHOULD be
            // avoided if possible".) Ignored, the operation has no body,
            // so a body sent to it is refused.
            let request_body = if openapi_30 && matches!(method, "get" | "head" | "delete") {
                None
            } else {
                compile_request_body(&document, &op_pointer, op)?
            };

            let servers = server_paths(op.get("servers"))?.unwrap_or_else(|| item_servers.clone());

            operations.insert(
                method.to_ascii_uppercase(),
                CompiledOperation { path_params, query_params, header_params, cookie_params, request_body, servers },
            );
        }

        let normalized = normalize_path(path_template).to_string();
        match routes.iter_mut().find(|(key, _)| *key == normalized) {
            Some((_, existing)) => {
                for (method, op) in operations {
                    if existing.operations.contains_key(&method) {
                        return Err(SpecError::PathTemplate(
                            path_template.clone(),
                            format!(
                                "{method} is already declared on '{}', which differs only by a trailing slash",
                                existing.template
                            ),
                        ));
                    }
                    existing.operations.insert(method, op);
                }
            }
            None => routes.push((normalized, CompiledRoute { template: path_template.clone(), operations })),
        }
    }

    let mut router = Router::new();
    let mut templates = Vec::new();
    let mut by_template = HashMap::new();
    let routes: Vec<CompiledRoute> = routes
        .into_iter()
        .enumerate()
        .map(|(index, (normalized, route))| {
            let refused = |e: String| SpecError::PathTemplate(route.template.clone(), e);
            match Template::several_in_a_segment(&normalized) {
                Some(template) => templates.push((template.map_err(refused)?, index)),
                None => router.insert(normalized.clone(), index).map_err(|e| refused(e.to_string()))?,
            }
            by_template.insert(normalized, index);
            Ok(route)
        })
        .collect::<Result<_, SpecError>>()?;

    let mut servers: Vec<String> = Vec::new();
    for op in routes.iter().flat_map(|route| route.operations.values()) {
        for server in &op.servers {
            if !servers.contains(server) {
                servers.push(server.clone());
            }
        }
    }
    servers.sort_by_key(|server| std::cmp::Reverse(server.len()));

    Ok(CompiledSpec { servers, routes, router, templates, by_template, document: document.root })
}

/// A parameter object located in the document, with `$ref` already followed.
#[derive(Clone)]
struct ParamNode {
    pointer: String,
    name: String,
    location: String,
    value: Value,
}

fn collect_params(document: &Document, owner_pointer: &str, owner: &Value) -> Result<Vec<ParamNode>, SpecError> {
    let Some((list_pointer, list)) = document.child(owner_pointer, owner, "parameters") else {
        return Ok(Vec::new());
    };
    let Some(list) = list.as_array() else {
        return Err(SpecError::Parse(format!("'parameters' at {list_pointer} must be an array")));
    };

    let mut params = Vec::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        let (pointer, value) = document.deref(format!("{list_pointer}/{index}"), entry)?;
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse(format!("parameter at {pointer} has no name")))?;
        let location = value
            .get("in")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse(format!("parameter '{name}' has no 'in'")))?;
        params.push(ParamNode {
            pointer,
            name: name.to_string(),
            location: location.to_string(),
            value: value.clone(),
        });
    }
    Ok(params)
}

/// OpenAPI: header parameters named Accept, Content-Type or Authorization
/// are ignored; those headers are governed by other parts of the spec.
fn is_ignored_header(name: &str) -> bool {
    ["accept", "content-type", "authorization"].iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn compile_param(document: &Document, param: &ParamNode) -> Result<CompiledParam, SpecError> {
    // OpenAPI 3.0.4, Parameter Object: "Parameter Objects MUST include
    // either a `content` field or a `schema` field, but not both", and of
    // `content`: "The map MUST only contain one entry."
    let invalid = |why: &str| SpecError::Parse(format!("parameter '{}' {why}", param.name));
    let schema_node = document.child(&param.pointer, &param.value, "schema");
    let content_node = document.child(&param.pointer, &param.value, "content");
    let (schema_node, content_type) = match (schema_node, content_node) {
        (Some(schema), None) => (Some(schema), None),
        (None, Some((content_pointer, content))) => {
            let entries = content
                .as_object()
                .filter(|c| c.len() == 1)
                .ok_or_else(|| invalid("has a 'content' that is not a map of one entry, which OpenAPI requires"))?;
            let (media_type, media) = entries.iter().next().expect("one entry");
            let mime: Mime =
                media_type.parse().map_err(|e| invalid(&format!("has an invalid media type '{media_type}': {e}")))?;
            let media_pointer = format!("{content_pointer}/{}", escape_pointer_token(media_type));
            // A Media Type Object's schema is optional: without one, only
            // the presence of the parameter is checked.
            (document.child(&media_pointer, media, "schema"), Some(mime))
        }
        (Some(_), Some(_)) => return Err(invalid("has both 'schema' and 'content', which OpenAPI forbids")),
        (None, None) => return Err(invalid("has neither 'schema' nor 'content', which OpenAPI requires")),
    };
    let (schema, schema_validator) = match schema_node {
        Some((pointer, schema)) => (Some(schema.clone()), Some(document.compile_schema(&pointer)?)),
        None => (None, None),
    };

    let location = match param.location.as_str() {
        "path" => ParamLocation::Path,
        "query" => ParamLocation::Query,
        "header" => ParamLocation::Header,
        "cookie" => ParamLocation::Cookie,
        other => {
            return Err(SpecError::Parse(format!("parameter '{}' has unknown location '{other}'", param.name)));
        }
    };
    let style = ParamStyle::parse(param.value.get("style").and_then(Value::as_str), location)?;
    let explode = param.value.get("explode").and_then(Value::as_bool).unwrap_or(style.default_explode());

    let required = param.value.get("required").and_then(Value::as_bool).unwrap_or(location == ParamLocation::Path);

    // OpenAPI 3.0.4, Parameter Object, `allowEmptyValue`: "This field is
    // valid only for `query` parameters".
    let allow_empty_value = location == ParamLocation::Query
        && param.value.get("allowEmptyValue").and_then(Value::as_bool).unwrap_or(false);

    Ok(CompiledParam {
        name: param.name.clone(),
        location,
        required,
        style,
        explode,
        allow_empty_value,
        content_type,
        schema,
        schema_validator,
    })
}

fn compile_request_body(
    document: &Document,
    op_pointer: &str,
    op: &Value,
) -> Result<Option<CompiledRequestBody>, SpecError> {
    let Some((body_pointer, body)) = document.child(op_pointer, op, "requestBody") else {
        return Ok(None);
    };
    let (body_pointer, body) = document.deref(body_pointer, body)?;

    let required = body.get("required").and_then(Value::as_bool).unwrap_or(false);

    let mut content = Vec::new();
    if let Some((content_pointer, content_obj)) = document.child(&body_pointer, body, "content") {
        let Some(entries) = content_obj.as_object() else {
            return Err(SpecError::Parse(format!("'content' at {content_pointer} must be an object")));
        };
        for (media_type_str, media) in entries {
            let media_type: Mime = media_type_str
                .parse()
                .map_err(|e| SpecError::Parse(format!("invalid request body media type '{media_type_str}': {e}")))?;
            let media_pointer = format!("{content_pointer}/{}", escape_pointer_token(media_type_str));

            let (schema, schema_validator) = match document.child(&media_pointer, media, "schema") {
                Some((pointer, schema)) => (Some(schema.clone()), Some(document.compile_schema(&pointer)?)),
                None => (None, None),
            };

            content.push(CompiledMediaType {
                media_type,
                schema,
                schema_validator,
                encoding: media.get("encoding").cloned(),
            });
        }
    }

    Ok(Some(CompiledRequestBody { required, content }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a spec whose paths all expose a GET with no parameters.
    fn build_spec(templates: &[&str]) -> CompiledSpec {
        let paths: Vec<String> = templates
            .iter()
            .map(|t| format!(r#""{t}": {{"get": {{"responses": {{"200": {{"description": "ok"}}}}}}}}"#))
            .collect();
        let json = format!(
            r#"{{"openapi": "3.1.0", "info": {{"title": "t", "version": "1"}}, "paths": {{{}}}}}"#,
            paths.join(",")
        );
        CompiledSpec::from_json(&json).unwrap()
    }

    #[test]
    fn test_simple_static_path() {
        let spec = build_spec(&["/users"]);
        let m = spec.match_route("/users").unwrap();
        assert_eq!(m.template, "/users");
        assert!(m.params.is_empty());
    }

    #[test]
    fn test_no_match() {
        let spec = build_spec(&["/users"]);
        assert!(spec.match_route("/posts").is_none());
    }

    #[test]
    fn test_path_with_param() {
        let spec = build_spec(&["/users/{id}"]);
        let m = spec.match_route("/users/123").unwrap();
        assert_eq!(m.template, "/users/{id}");
        assert_eq!(m.params, vec![("id", "123")]);
    }

    #[test]
    fn test_multiple_params() {
        let spec = build_spec(&["/users/{userId}/posts/{postId}"]);
        let m = spec.match_route("/users/42/posts/99").unwrap();
        assert_eq!(m.template, "/users/{userId}/posts/{postId}");
        assert_eq!(m.params, vec![("userId", "42"), ("postId", "99")]);
    }

    #[test]
    fn test_no_match_extra_segments() {
        let spec = build_spec(&["/users/{id}"]);
        assert!(spec.match_route("/users/123/extra").is_none());
    }

    #[test]
    fn test_no_match_too_few_segments() {
        let spec = build_spec(&["/users/{id}"]);
        assert!(spec.match_route("/users").is_none());
    }

    #[test]
    fn test_static_over_param_priority() {
        let spec = build_spec(&["/users/me", "/users/{id}"]);
        let m = spec.match_route("/users/me").unwrap();
        assert_eq!(m.template, "/users/me");
        assert!(m.params.is_empty());

        let m = spec.match_route("/users/123").unwrap();
        assert_eq!(m.template, "/users/{id}");
        assert_eq!(m.params, vec![("id", "123")]);
    }

    #[test]
    fn test_different_param_names_at_same_position() {
        let spec = build_spec(&["/users/{id}", "/users/{userId}/posts"]);
        let m = spec.match_route("/users/5").unwrap();
        assert_eq!(m.params, vec![("id", "5")]);

        let m = spec.match_route("/users/5/posts").unwrap();
        assert_eq!(m.template, "/users/{userId}/posts");
        assert_eq!(m.params, vec![("userId", "5")]);
    }

    #[test]
    fn test_param_with_suffix() {
        let spec = build_spec(&["/files/{name}.json"]);
        let m = spec.match_route("/files/report.json").unwrap();
        assert_eq!(m.params, vec![("name", "report")]);
        assert!(spec.match_route("/files/report.xml").is_none());
    }

    #[test]
    fn test_duplicate_template_with_different_param_name_is_rejected() {
        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
            "/pets/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/pets/{petId}": {"get": {"responses": {"200": {"description": "ok"}}}}
        }}"#;
        assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::PathTemplate(..))));
    }

    #[test]
    fn test_multiple_routes() {
        let spec = build_spec(&["/users", "/users/{id}", "/posts", "/posts/{id}/comments"]);
        assert!(spec.match_route("/users").is_some());
        assert!(spec.match_route("/users/5").is_some());
        assert!(spec.match_route("/posts").is_some());
        assert!(spec.match_route("/posts/1/comments").is_some());
        assert!(spec.match_route("/other").is_none());
    }

    #[test]
    fn test_trailing_slash() {
        let spec = build_spec(&["/users", "/posts/"]);
        assert!(spec.match_route("/users/").is_some());
        assert!(spec.match_route("/posts").is_some());
        assert!(spec.match_route("/posts/").is_some());
    }

    #[test]
    fn test_slash_variants_merge_or_conflict() {
        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
            "/users": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/users/": {"post": {"responses": {"200": {"description": "ok"}}}}
        }}"#;
        let spec = CompiledSpec::from_json(json).unwrap();
        let m = spec.match_route("/users").unwrap();
        assert!(m.check_method("GET").is_ok());
        assert!(m.check_method("POST").is_ok());

        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
            "/users": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/users/": {"get": {"responses": {"200": {"description": "ok"}}}}
        }}"#;
        assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::PathTemplate(..))));
    }

    #[test]
    fn test_head_falls_back_to_get() {
        let spec = build_spec(&["/users"]);
        let m = spec.match_route("/users").unwrap();
        assert!(m.check_method("HEAD").is_ok());
        assert!(m.check_method("head").is_ok());
        assert!(m.check_method("OPTIONS").is_err());
    }

    #[test]
    fn test_param_rejects_empty_segment() {
        let spec = build_spec(&["/users/{id}/posts"]);
        assert!(spec.match_route("/users//posts").is_none());
    }

    #[test]
    fn test_root_path() {
        let spec = build_spec(&["/"]);
        assert!(spec.match_route("/").is_some());
        assert!(spec.match_route("").is_some());
    }

    #[test]
    fn test_method_check() {
        let spec = build_spec(&["/users"]);
        let m = spec.match_route("/users").unwrap();
        assert!(m.check_method("get").is_ok());
        let err = m.check_method("DELETE").err().expect("DELETE must be rejected");
        assert_eq!(err, Unmatched::Method { allowed: vec!["GET".to_string()] });
    }

    #[test]
    fn test_nested_component_refs_resolve() {
        let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
          "components": {"schemas": {
            "Owner": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}},
            "Pet": {"type": "object", "properties": {"owner": {"$ref": "#/components/schemas/Owner"}}}
          }},
          "paths": {"/pets": {"post": {
            "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}},
            "responses": {"201": {"description": "ok"}}}}}}"##;
        let spec = CompiledSpec::from_json(json).expect("nested $ref must compile");
        let m = spec.match_route("/pets").unwrap();
        let op = m.check_method("POST").unwrap();
        let body = op.request_body.as_ref().unwrap();
        let validator = body.content[0].schema_validator.as_ref().unwrap();
        assert!(validator.is_valid(&json!({"owner": {"name": "x"}})));
        assert!(!validator.is_valid(&json!({"owner": {}})));
    }

    #[test]
    fn test_component_request_body_and_parameter_refs() {
        let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
          "components": {
            "parameters": {"Page": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
            "requestBodies": {"Pet": {"required": true, "content": {"application/json": {"schema": {"type": "object", "required": ["name"]}}}}}
          },
          "paths": {"/pets": {"post": {
            "parameters": [{"$ref": "#/components/parameters/Page"}],
            "requestBody": {"$ref": "#/components/requestBodies/Pet"},
            "responses": {"201": {"description": "ok"}}}}}}"##;
        let spec = CompiledSpec::from_json(json).unwrap();
        let op = spec.match_route("/pets").unwrap().check_method("POST").unwrap();
        assert_eq!(op.query_params[0].name, "page");
        let body = op.request_body.as_ref().unwrap();
        assert!(body.required);
        let validator = body.content[0].schema_validator.as_ref().unwrap();
        assert!(!validator.is_valid(&json!({})));
    }

    #[test]
    fn test_reserved_header_params_are_ignored() {
        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
            "parameters": [
                {"name": "Authorization", "in": "header", "required": true, "schema": {"type": "string"}},
                {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}
            ],
            "responses": {"200": {"description": "ok"}}}}}}"#;
        let spec = CompiledSpec::from_json(json).unwrap();
        let op = spec.match_route("/x").unwrap().check_method("GET").unwrap();
        let names: Vec<&str> = op.header_params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["X-Trace"]);
    }

    #[test]
    fn test_unresolvable_path_level_param_ref_is_an_error() {
        let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {
            "parameters": [{"$ref": "#/components/parameters/Missing"}],
            "get": {"responses": {"200": {"description": "ok"}}}}}}"##;
        assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::RefResolution(_))));
    }

    #[test]
    fn test_unknown_keywords_survive_compilation() {
        // Keywords oas-typed parsers tend to drop must still be enforced.
        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"post": {
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "not": {"required": ["forbidden"]},
                "patternProperties": {"^n_": {"type": "integer"}}
            }}}},
            "responses": {"200": {"description": "ok"}}}}}}"#;
        let spec = CompiledSpec::from_json(json).unwrap();
        let op = spec.match_route("/x").unwrap().check_method("POST").unwrap();
        let v = op.request_body.as_ref().unwrap().content[0].schema_validator.as_ref().unwrap();
        assert!(!v.is_valid(&json!({"forbidden": 1})));
        assert!(!v.is_valid(&json!({"n_a": "x"})));
        assert!(v.is_valid(&json!({"n_a": 1})));
    }

    #[test]
    fn test_from_json_parse_error() {
        assert!(matches!(CompiledSpec::from_json("not json"), Err(SpecError::Parse(_))));
    }

    #[test]
    fn yaml_documents_compile() {
        let spec = CompiledSpec::from_yaml(
            r#"
openapi: 3.0.3
info: {title: t, version: "1"}
components:
  schemas:
    Pet: &pet
      type: object
      required: [name]
      properties:
        name: {type: string}
paths:
  /pets:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: *pet
      responses:
        200: {description: ok}
"#,
        )
        .unwrap();
        let op = spec.match_route("/pets").unwrap().check_method("POST").unwrap();
        let v = op.request_body.as_ref().unwrap().content[0].schema_validator.as_ref().unwrap();
        assert!(v.is_valid(&json!({"name": "Rex"})));
        assert!(!v.is_valid(&json!({})));

        assert!(matches!(CompiledSpec::from_yaml("openapi: [").unwrap_err(), SpecError::Parse(_)));
    }

    /// A merge key (`<<`) merges, at any depth, and keys that are numbers
    /// are strings. (`<<` was a property name, and the merged constraints
    /// were lost.) A tag, a key that is not a scalar and a number JSON
    /// cannot hold are load errors.
    #[test]
    fn yaml_merge_keys_and_scalars() {
        let spec = CompiledSpec::from_yaml(
            r#"
openapi: 3.0.4
info: {title: t, version: "1"}
x-base: &base
  type: object
  required: [name]
  properties:
    name: {type: string, maxLength: 3}
paths:
  /pets:
    post:
      requestBody:
        content:
          application/json:
            schema:
              <<: *base
              additionalProperties: false
      responses:
        200: {description: ok}
"#,
        )
        .unwrap();
        let op = spec.match_route("/pets").unwrap().check_method("POST").unwrap();
        let v = op.request_body.as_ref().unwrap().content[0].schema_validator.as_ref().unwrap();
        assert!(v.is_valid(&json!({"name": "Rex"})));
        assert!(!v.is_valid(&json!({"name": "Rexy"})));
        assert!(!v.is_valid(&json!({})));
        assert!(!v.is_valid(&json!({"name": "Rex", "other": 1})));
        let responses = &spec.document()["paths"]["/pets"]["post"]["responses"];
        assert!(responses.get("200").is_some());

        let refused = |yaml: &str| {
            let doc = format!("openapi: 3.0.4\ninfo: {{title: t, version: '1'}}\npaths: {{}}\n{yaml}\n");
            matches!(CompiledSpec::from_yaml(&doc), Err(SpecError::Parse(_)))
        };
        assert!(!refused("x-n: 1"));
        assert!(refused("x-t: !custom 5"));
        assert!(refused("x-k: {[1]: a}"));
        assert!(refused("x-n: .nan"));
        assert!(refused("x-k: {a: 1, a: 2}"));
        assert!(refused("x-m: {<<: 1}"));

        // A key is its text; an earlier map of a merge list wins.
        let spec = CompiledSpec::from_yaml(
            "openapi: 3.0.4\ninfo: {title: t, version: '1'}\npaths: {}\n\
             x-k: {0x1F: a, 1.10: b, ~: c, true: d}\n\
             x-m: {<<: [{a: 1, b: 1}, {a: 2, c: 2}], b: 0}\n",
        )
        .unwrap();
        assert_eq!(spec.document()["x-k"], json!({"0x1F": "a", "1.10": "b", "~": "c", "true": "d"}));
        assert_eq!(spec.document()["x-m"], json!({"a": 1, "b": 0, "c": 2}));
    }

    fn spec_with_servers(servers: &str) -> CompiledSpec {
        CompiledSpec::from_json(&format!(
            r#"{{"openapi": "3.1.0", "info": {{"title": "t", "version": "1"}}, "servers": {servers},
                "paths": {{"/pets": {{"get": {{"responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
        ))
        .unwrap()
    }

    /// Every value of a variable's `enum` is a server, besides its
    /// `default` (only the default was).
    #[test]
    fn server_paths_prefix_every_route() {
        let spec = spec_with_servers(
            r#"[{"url": "https://api.example.com/v1/"}, {"url": "/v2"},
                {"url": "https://{env}.example.com/{version}", "variables": {
                    "env": {"default": "prod"}, "version": {"default": "v3", "enum": ["v3", "v4"]}}}]"#,
        );
        assert_eq!(spec.server_prefixes(), ["/v1", "/v2", "/v3", "/v4"]);
        for path in ["/v1/pets", "/v2/pets/", "/v3/pets", "/v4/pets"] {
            assert!(spec.find("GET", path).is_ok(), "{path}");
        }
        assert_eq!(spec.find("GET", "/pets").err(), Some(Miss::Unmatched(Unmatched::Path)), "base path is required");
        assert_eq!(
            spec.find("GET", "/v10/pets").err(),
            Some(Miss::Unmatched(Unmatched::Path)),
            "prefix must end at a segment"
        );
    }

    /// A server without a path serves at the root, also beside servers
    /// with one (it was dropped when another had a path). A relative URL
    /// is taken from the root.
    #[test]
    fn servers_without_a_path_serve_at_the_root() {
        let spec = spec_with_servers(r#"[{"url": "https://api.example.com"}, {"url": "/"}]"#);
        assert_eq!(spec.server_prefixes(), [""]);
        assert!(spec.find("GET", "/pets").is_ok());

        let spec = spec_with_servers(r#"[{"url": "https://api.example.com"}, {"url": "/v1"}]"#);
        assert_eq!(spec.server_prefixes(), ["/v1", ""]);
        assert!(spec.find("GET", "/pets").is_ok());
        assert!(spec.find("GET", "/v1/pets").is_ok());

        let longest_first = spec_with_servers(r#"[{"url": "/api"}, {"url": "/api/v1"}]"#);
        assert_eq!(longest_first.server_prefixes(), ["/api/v1", "/api"]);
        assert!(longest_first.find("GET", "/api/v1/pets").is_ok());
        assert!(longest_first.find("GET", "/api/pets").is_ok());

        let relative = spec_with_servers(r#"[{"url": "v1"}, {"url": "./v2/"}, {"url": "//cdn.example.com/v3?x#y"}]"#);
        assert_eq!(relative.server_prefixes(), ["/v1", "/v2", "/v3"]);
        assert!(CompiledSpec::from_json(
            r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "../v1"}], "paths": {}}"#
        )
        .is_err());
    }

    /// The servers of a Path Item replace the document's, and those of an
    /// operation replace both (they were ignored).
    #[test]
    fn servers_are_overridden_below() {
        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "servers": [{"url": "/api"}],
            "paths": {
                "/pets": {"servers": [{"url": "/pets-api"}],
                    "get": {"responses": {"200": {"description": "ok"}}},
                    "post": {"servers": [{"url": "/write"}], "responses": {"200": {"description": "ok"}}}},
                "/owners": {"get": {"responses": {"200": {"description": "ok"}}}}
            }}"#,
        )
        .unwrap();
        assert!(spec.find("GET", "/pets-api/pets").is_ok());
        assert!(spec.find("POST", "/write/pets").is_ok());
        assert!(spec.find("GET", "/api/owners").is_ok());
        assert_eq!(spec.find("GET", "/api/pets").err(), Some(Miss::Unmatched(Unmatched::Path)));
        assert_eq!(
            spec.find("POST", "/pets-api/pets").err(),
            Some(Miss::Unmatched(Unmatched::Method { allowed: vec!["GET".into()] }))
        );
        assert_eq!(
            spec.find("GET", "/write/pets").err(),
            Some(Miss::Unmatched(Unmatched::Method { allowed: vec!["POST".into()] }))
        );
    }

    #[test]
    fn server_variables_need_defaults() {
        let err = CompiledSpec::from_json(
            r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
                "servers": [{"url": "/{v}", "variables": {"v": {"enum": ["a"]}}}], "paths": {}}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("server variable 'v' has no default"), "{err}");

        let undeclared = CompiledSpec::from_json(
            r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
                "servers": [{"url": "/{v}"}], "paths": {}}"#,
        );
        assert!(undeclared.is_err());
    }

    #[test]
    fn operation_by_template_and_most_specific_media_type() {
        let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/pets/{id}": {"post": {
            "requestBody": {"content": {
                "*/*": {},
                "application/*": {},
                "application/json": {"schema": {"type": "object", "required": ["name"]}}
            }},
            "responses": {"200": {"description": "ok"}}}}}}"#;
        let spec = CompiledSpec::from_json(json).unwrap();
        let op = spec.operation("/pets/{id}", "post").unwrap();
        assert!(spec.operation("/pets/{id}", "DELETE").is_none());
        assert!(spec.operation("/pets", "POST").is_none());

        let body = op.request_body.as_ref().unwrap();
        let pick = |ct: &str| body.find_media_type(&ct.parse().unwrap()).unwrap().media_type.to_string();
        assert_eq!(pick("application/json"), "application/json");
        assert_eq!(pick("application/xml"), "application/*");
        assert_eq!(pick("text/plain"), "*/*");
    }
}
