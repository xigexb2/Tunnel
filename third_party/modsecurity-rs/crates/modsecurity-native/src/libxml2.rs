//! libxml2: the C library under the XML support (feature `libxml2`).
//!
//! The FFI declarations (the private `ffi` module) and a safe API over
//! them: the parsers of the XML request body processor ([`PushParser`],
//! building a [`Document`], and [`SaxParser`], reporting elements to a
//! [`SaxHandler`]), and what the rules do with a document (XPath, DTD and
//! schema validation). All the `unsafe` code of the XML support is here.

use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::{self, NonNull};

/// The subset of the libxml2 C API used by ModSecurity.
///
/// Only the leading members of the libxml2 structures whose fields are read
/// directly are declared; those members have kept their position since
/// libxml2 2.0 (the structures are only ever accessed through pointers
/// handed out by libxml2).
#[allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code)]
mod ffi {
    use std::ffi::{c_char, c_int, c_uint, c_void};

    /// `xmlDoc` (opaque).
    #[repr(C)]
    pub struct xmlDoc {
        _private: [u8; 0],
    }

    /// `xmlValidCtxt` (opaque).
    #[repr(C)]
    pub struct xmlValidCtxt {
        _private: [u8; 0],
    }

    /// `xmlDtd` (opaque).
    #[repr(C)]
    pub struct xmlDtd {
        _private: [u8; 0],
    }

    /// `xmlNode` (opaque).
    #[repr(C)]
    pub struct xmlNode {
        _private: [u8; 0],
    }

    /// The leading members of `struct _xmlParserInputBuffer`.
    #[repr(C)]
    pub struct xmlParserInputBuffer {
        pub context: *mut c_void,
        pub readcallback: *const c_void,
        pub closecallback: *const c_void,
        /// what decodes the input, null when it is read as it is (UTF-8)
        pub encoder: *mut xmlCharEncodingHandler,
    }

    /// The leading member of `struct _xmlCharEncodingHandler`.
    #[repr(C)]
    pub struct xmlCharEncodingHandler {
        pub name: *const c_char,
    }

    /// `xmlEnumeration` (opaque).
    #[repr(C)]
    pub struct xmlEnumeration {
        _private: [u8; 0],
    }

    /// The leading members of `struct _xmlParserInput`.
    #[repr(C)]
    pub struct xmlParserInput {
        pub buf: *mut xmlParserInputBuffer,
        pub filename: *const c_char,
        pub directory: *const c_char,
        /// the start of what the parser has of the input, decoded
        pub base: *const u8,
        /// the byte the parser is at
        pub cur: *const u8,
        /// the end of what the parser has
        pub end: *const u8,
    }

    /// `xmlXPathContext` (opaque).
    #[repr(C)]
    pub struct xmlXPathContext {
        _private: [u8; 0],
    }

    /// `xmlSchemaParserCtxt` (opaque).
    #[repr(C)]
    pub struct xmlSchemaParserCtxt {
        _private: [u8; 0],
    }

    /// `xmlSchema` (opaque).
    #[repr(C)]
    pub struct xmlSchema {
        _private: [u8; 0],
    }

    /// `xmlSchemaValidCtxt` (opaque).
    #[repr(C)]
    pub struct xmlSchemaValidCtxt {
        _private: [u8; 0],
    }

    /// The leading members of `struct _xmlParserCtxt`.
    #[repr(C)]
    pub struct xmlParserCtxt {
        pub sax: *mut xmlSAXHandler,
        pub userData: *mut c_void,
        /// the document being built
        pub myDoc: *mut xmlDoc,
        /// is the document well formed?
        pub wellFormed: c_int,
        pub replaceEntities: c_int,
        /// the version of the XML declaration
        pub version: *const u8,
        /// the encoding the XML declaration names
        pub encoding: *const u8,
        pub standalone: c_int,
        pub html: c_int,
        /// the input being read
        pub input: *mut xmlParserInput,
    }

    /// The leading members of `struct _xmlNodeSet`.
    #[repr(C)]
    pub struct xmlNodeSet {
        pub nodeNr: c_int,
        pub nodeMax: c_int,
        pub nodeTab: *mut *mut xmlNode,
    }

    /// The leading members of `struct _xmlXPathObject`.
    #[repr(C)]
    pub struct xmlXPathObject {
        pub type_: c_int,
        pub nodesetval: *mut xmlNodeSet,
    }

    /// The leading members of `struct _xmlError`.
    #[repr(C)]
    pub struct xmlError {
        pub domain: c_int,
        pub code: c_int,
        pub message: *mut c_char,
        pub level: c_int,
    }

    /// `XML_ERR_WARNING` (`xmlErrorLevel`)
    pub const XML_ERR_WARNING: c_int = 1;

    /// `XML_FROM_SCHEMASP` / `XML_FROM_SCHEMASV` (`xmlErrorDomain`)
    pub const XML_FROM_SCHEMASP: c_int = 16;
    pub const XML_FROM_SCHEMASV: c_int = 17;

    pub const XML_PARSE_NOERROR: c_int = 1 << 5;
    pub const XML_PARSE_NOWARNING: c_int = 1 << 6;
    pub const XML_PARSE_NONET: c_int = 1 << 11;

    pub const XML_SAX2_MAGIC: c_uint = 0xDEED_BEAF;

    pub type charactersSAXFunc = unsafe extern "C" fn(ctx: *mut c_void, ch: *const u8, len: c_int);
    pub type startElementNsSAX2Func = unsafe extern "C" fn(
        ctx: *mut c_void,
        localname: *const u8,
        prefix: *const u8,
        URI: *const u8,
        nb_namespaces: c_int,
        namespaces: *mut *const u8,
        nb_attributes: c_int,
        nb_defaulted: c_int,
        attributes: *mut *const u8,
    );
    pub type endElementNsSAX2Func =
        unsafe extern "C" fn(ctx: *mut c_void, localname: *const u8, prefix: *const u8, URI: *const u8);
    /// `internalSubsetSAXFunc` and `externalSubsetSAXFunc`.
    pub type subsetSAXFunc =
        unsafe extern "C" fn(ctx: *mut c_void, name: *const u8, ExternalID: *const u8, SystemID: *const u8);
    /// Returns an `xmlEntity`, or null for an entity that is not known.
    pub type getEntitySAXFunc = unsafe extern "C" fn(ctx: *mut c_void, name: *const u8) -> *mut c_void;
    pub type entityDeclSAXFunc = unsafe extern "C" fn(
        ctx: *mut c_void,
        name: *const u8,
        type_: c_int,
        publicId: *const u8,
        systemId: *const u8,
        content: *mut u8,
    );
    pub type attributeDeclSAXFunc = unsafe extern "C" fn(
        ctx: *mut c_void,
        elem: *const u8,
        fullname: *const u8,
        type_: c_int,
        def: c_int,
        defaultValue: *const u8,
        tree: *mut xmlEnumeration,
    );
    pub type xmlStructuredErrorFunc = unsafe extern "C" fn(userData: *mut c_void, error: *const xmlError);
    pub type xmlParserInputBufferCreateFilenameFunc =
        unsafe extern "C" fn(URI: *const c_char, enc: c_int) -> *mut xmlParserInputBuffer;
    pub type xmlFreeFunc = unsafe extern "C" fn(mem: *mut c_void);

    /// `struct _xmlSAXHandler` (complete: libxml2 reads all of it).
    #[repr(C)]
    #[derive(Debug)]
    pub struct xmlSAXHandler {
        pub internalSubset: Option<subsetSAXFunc>,
        /// `isStandalone` .. `resolveEntity`, unused.
        pub sax1_entities: [*const c_void; 4],
        pub getEntity: Option<getEntitySAXFunc>,
        pub entityDecl: Option<entityDeclSAXFunc>,
        pub notationDecl: *const c_void,
        pub attributeDecl: Option<attributeDeclSAXFunc>,
        /// `elementDecl` .. `reference`, unused.
        pub sax1_document: [*const c_void; 8],
        pub characters: Option<charactersSAXFunc>,
        /// `ignorableWhitespace` .. `cdataBlock`, unused.
        pub sax1_tail: [*const c_void; 8],
        pub externalSubset: Option<subsetSAXFunc>,
        pub initialized: c_uint,
        pub _private: *mut c_void,
        pub startElementNs: Option<startElementNsSAX2Func>,
        pub endElementNs: Option<endElementNsSAX2Func>,
        pub serror: Option<xmlStructuredErrorFunc>,
    }

    impl xmlSAXHandler {
        /// A handler with every callback unset (what `memset(.., 0, ..)` gives in C).
        pub fn zeroed() -> Self {
            xmlSAXHandler {
                internalSubset: None,
                sax1_entities: [std::ptr::null(); 4],
                getEntity: None,
                entityDecl: None,
                notationDecl: std::ptr::null(),
                attributeDecl: None,
                sax1_document: [std::ptr::null(); 8],
                characters: None,
                sax1_tail: [std::ptr::null(); 8],
                externalSubset: None,
                initialized: 0,
                _private: std::ptr::null_mut(),
                startElementNs: None,
                endElementNs: None,
                serror: None,
            }
        }
    }

    #[link(name = "xml2")]
    unsafe extern "C" {
        pub static xmlFree: Option<xmlFreeFunc>;

        pub fn xmlInitParser();
        pub fn xmlSchemaInitTypes() -> c_int;

        // Push parser
        pub fn xmlCreatePushParserCtxt(
            sax: *mut xmlSAXHandler,
            user_data: *mut c_void,
            chunk: *const c_char,
            size: c_int,
            filename: *const c_char,
        ) -> *mut xmlParserCtxt;
        pub fn xmlParseChunk(ctxt: *mut xmlParserCtxt, chunk: *const c_char, size: c_int, terminate: c_int) -> c_int;
        pub fn xmlStopParser(ctxt: *mut xmlParserCtxt);
        pub fn xmlFreeParserCtxt(ctxt: *mut xmlParserCtxt);
        pub fn xmlCtxtSetOptions(ctxt: *mut xmlParserCtxt, options: c_int) -> c_int;
        pub fn xmlFreeDoc(doc: *mut xmlDoc);

        // The document type declaration
        pub fn xmlSAX2InternalSubset(ctx: *mut c_void, name: *const u8, ExternalID: *const u8, SystemID: *const u8);
        pub fn xmlFreeEnumeration(cur: *mut xmlEnumeration);

        // External entities
        pub fn xmlParserInputBufferCreateFilenameDefault(
            func: Option<xmlParserInputBufferCreateFilenameFunc>,
        ) -> Option<xmlParserInputBufferCreateFilenameFunc>;
        pub fn __xmlParserInputBufferCreateFilename(URI: *const c_char, enc: c_int) -> *mut xmlParserInputBuffer;

        // Tree / XPath
        pub fn xmlNodeGetContent(node: *const xmlNode) -> *mut u8;
        pub fn xmlXPathNewContext(doc: *mut xmlDoc) -> *mut xmlXPathContext;
        pub fn xmlXPathFreeContext(ctxt: *mut xmlXPathContext);
        pub fn xmlXPathRegisterNs(ctxt: *mut xmlXPathContext, prefix: *const u8, ns_uri: *const u8) -> c_int;
        pub fn xmlXPathEvalExpression(str: *const u8, ctxt: *mut xmlXPathContext) -> *mut xmlXPathObject;
        pub fn xmlXPathFreeObject(obj: *mut xmlXPathObject);

        // DTD validation
        pub fn xmlParseDTD(ExternalID: *const u8, SystemID: *const u8) -> *mut xmlDtd;
        pub fn xmlFreeDtd(dtd: *mut xmlDtd);
        pub fn xmlNewValidCtxt() -> *mut xmlValidCtxt;
        pub fn xmlFreeValidCtxt(ctxt: *mut xmlValidCtxt);
        pub fn xmlValidateDtd(ctxt: *mut xmlValidCtxt, doc: *mut xmlDoc, dtd: *mut xmlDtd) -> c_int;

        // Error reporting (the structured handler is thread local)
        pub fn xmlSetStructuredErrorFunc(ctx: *mut c_void, handler: Option<xmlStructuredErrorFunc>);
        pub fn __xmlStructuredError() -> *mut Option<xmlStructuredErrorFunc>;
        pub fn __xmlStructuredErrorContext() -> *mut *mut c_void;

        // Schema validation
        pub fn xmlSchemaNewParserCtxt(URL: *const c_char) -> *mut xmlSchemaParserCtxt;
        pub fn xmlSchemaSetParserStructuredErrors(
            ctxt: *mut xmlSchemaParserCtxt,
            serror: Option<xmlStructuredErrorFunc>,
            ctx: *mut c_void,
        );
        pub fn xmlSchemaParse(ctxt: *mut xmlSchemaParserCtxt) -> *mut xmlSchema;
        pub fn xmlSchemaFreeParserCtxt(ctxt: *mut xmlSchemaParserCtxt);
        pub fn xmlSchemaFree(schema: *mut xmlSchema);
        pub fn xmlSchemaNewValidCtxt(schema: *mut xmlSchema) -> *mut xmlSchemaValidCtxt;
        pub fn xmlSchemaFreeValidCtxt(ctxt: *mut xmlSchemaValidCtxt);
        pub fn xmlSchemaSetValidStructuredErrors(
            ctxt: *mut xmlSchemaValidCtxt,
            serror: Option<xmlStructuredErrorFunc>,
            ctx: *mut c_void,
        );
        pub fn xmlSchemaValidateDoc(ctxt: *mut xmlSchemaValidCtxt, doc: *mut xmlDoc) -> c_int;
    }

    /// Frees memory handed out by libxml2 (`xmlFree`).
    ///
    /// # Safety
    /// `p` must be null or memory allocated by libxml2 and not freed yet.
    pub unsafe fn xml_free(p: *mut c_void) {
        // SAFETY: xmlFree is initialised by libxml2 before any allocation it
        // hands out; the caller guarantees `p` is such an allocation.
        unsafe {
            if let Some(f) = xmlFree {
                f(p);
            }
        }
    }

    /// The bytes of a NUL terminated libxml2 string.
    ///
    /// # Safety
    /// `p` must be null or point to a NUL terminated string that outlives
    /// the returned slice.
    pub unsafe fn c_bytes<'s>(p: *const u8) -> &'s [u8] {
        if p.is_null() {
            return &[];
        }
        // SAFETY: guaranteed by the caller.
        unsafe { std::ffi::CStr::from_ptr(p as *const c_char).to_bytes() }
    }
}

// ---------------------------------------------------------------------------
// Safe API
// ---------------------------------------------------------------------------

/// Initialises libxml2, once per process (later calls do nothing):
/// `xmlInitParser()` and the built-in types of XML schemas.
///
/// libxml2 sets those types up on the first schema it parses, and that is
/// not thread safe: two threads parsing their first schemas at once fail
/// to load them ("the given type is not a built-in type") or free memory
/// twice (libxml2 2.14). Set up here before any schema is parsed, they are
/// only read afterwards. [`Schema::load`] calls this, so that no caller
/// has to.
pub fn init_parser() {
    static INIT: std::sync::Once = std::sync::Once::new();
    // SAFETY: both take no arguments; `Once` runs them on one thread, once,
    // before any other call of this function returns.
    INIT.call_once(|| unsafe {
        ffi::xmlInitParser();
        ffi::xmlSchemaInitTypes();
    });
}

thread_local! {
    /// What [`allow_external_entities`] last set on this thread (libxml2's
    /// loader setting is per thread too).
    static EXTERNAL_ENTITIES: Cell<bool> = const { Cell::new(true) };
}

/// Whether the parsers of this thread may load external entities (the
/// libxml2 default loader) or load none (`SecXMLExternalEntity Off`). The
/// setting also applies to the files [`Dtd::load`] and [`Schema::load`]
/// read: with external entities off, they load nothing.
pub fn allow_external_entities(allowed: bool) {
    EXTERNAL_ENTITIES.set(allowed);
    /// An external entity loader that loads nothing.
    unsafe extern "C" fn load_nothing(_uri: *const c_char, _enc: c_int) -> *mut ffi::xmlParserInputBuffer {
        ptr::null_mut()
    }
    let loader: ffi::xmlParserInputBufferCreateFilenameFunc =
        if allowed { ffi::__xmlParserInputBufferCreateFilename } else { load_nothing };
    // SAFETY: sets libxml2's (thread local) external entity loader to a
    // function with the expected signature.
    unsafe {
        ffi::xmlParserInputBufferCreateFilenameDefault(Some(loader));
    }
}

/// A message libxml2 reports while validating.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    /// The message text (as libxml2 formats it).
    pub text: &'a [u8],
    /// A warning (not an error).
    pub warning: bool,
    /// Raised by the schema code (`XML_FROM_SCHEMASP`/`XML_FROM_SCHEMASV`),
    /// not by the parser reading the schema document.
    pub from_schema: bool,
}

/// Where libxml2's structured error callbacks deliver the messages.
type Sink<'a> = &'a mut dyn FnMut(Message<'_>);

/// The structured error callback: `ctx` is a `*mut Sink`.
unsafe extern "C" fn deliver(ctx: *mut c_void, error: *const ffi::xmlError) {
    if ctx.is_null() || error.is_null() {
        return;
    }
    // SAFETY: libxml2 passes the context given with this callback (a live
    // `*mut Sink`, see the callers) and a live error whose message is null
    // or NUL terminated.
    unsafe {
        let sink = &mut *ctx.cast::<Sink<'_>>();
        let e = &*error;
        sink(Message {
            text: ffi::c_bytes(e.message as *const u8),
            warning: e.level == ffi::XML_ERR_WARNING,
            from_schema: matches!(e.domain, ffi::XML_FROM_SCHEMASP | ffi::XML_FROM_SCHEMASV),
        });
    }
}

/// An owned libxml2 parser context, freed (with the document it may hold)
/// on drop.
#[derive(Debug)]
struct ParserCtxt(NonNull<ffi::xmlParserCtxt>);

impl ParserCtxt {
    /// `xmlCreatePushParserCtxt` with the whole input, which is parsed by
    /// [`Self::finish`]. Parser errors are not printed, and the parser
    /// fetches nothing over the network, loads no external subset,
    /// substitutes no entity and adds no attribute default, whatever the
    /// defaults of the process are (another user of libxml2 in the process
    /// may have changed them).
    fn new(sax: *mut ffi::xmlSAXHandler, input: &[u8], filename: Option<&CStr>) -> Option<Self> {
        let filename = filename.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: chunk/size describe `input`; `sax` is null or a handler
        // that outlives the context (see `SaxParser`); the filename is null
        // or NUL terminated.
        let p = unsafe {
            ffi::xmlCreatePushParserCtxt(sax, ptr::null_mut(), input.as_ptr().cast(), c_len(input), filename)
        };
        let ctxt = ParserCtxt(NonNull::new(p)?);
        // SAFETY: the context is live. The options not given are turned off.
        unsafe {
            let options = ffi::XML_PARSE_NOWARNING | ffi::XML_PARSE_NOERROR | ffi::XML_PARSE_NONET;
            ffi::xmlCtxtSetOptions(ctxt.as_ptr(), options);
        }
        Some(ctxt)
    }

    fn as_ptr(&self) -> *mut ffi::xmlParserCtxt {
        self.0.as_ptr()
    }

    /// Ends the input (the final `xmlParseChunk`): whether libxml2 read
    /// all of it as a well-formed document. Both of its answers count: a
    /// libxml2 that stops at bytes it cannot decode may report the error
    /// and leave `wellFormed` set, with the document read so far.
    fn finish(&self) -> bool {
        // SAFETY: the context is live; no more bytes are given.
        let read = unsafe { ffi::xmlParseChunk(self.as_ptr(), ptr::null(), 0, 1) == 0 };
        // SAFETY: the context is live while `self` exists.
        read && unsafe { (*self.as_ptr()).wellFormed == 1 }
    }

    /// Whether the document type declaration that libxml2 is reporting
    /// (`internalSubset`) has an internal subset. libxml2 reports the
    /// declaration once it has read its name and its external identifier,
    /// and the white space after them: the next byte is the `[` that opens
    /// the internal subset, or the `>` that ends the declaration.
    ///
    /// # Safety
    /// `ctxt` must be a live parser context.
    unsafe fn at_internal_subset(ctxt: *mut ffi::xmlParserCtxt) -> bool {
        // SAFETY: the context is live (the caller); its input is null or
        // live, and `cur` is null or inside what the input holds when it
        // is before `end`.
        unsafe {
            let Some(input) = (*ctxt).input.as_ref() else {
                return false;
            };
            !input.cur.is_null() && input.cur < input.end && *input.cur == b'['
        }
    }

    /// How the parse ended, with what the context knows of the input.
    fn outcome(&self, well_formed: bool, internal_subset: bool) -> Outcome {
        /// A copy of the string at `p`, if there is one.
        ///
        /// # Safety
        /// `p` must be null or a NUL terminated string.
        unsafe fn copy(p: *const u8) -> Option<Vec<u8>> {
            // SAFETY: guaranteed by the caller.
            (!p.is_null()).then(|| unsafe { ffi::c_bytes(p) }.to_vec())
        }
        // SAFETY: the context is live; its strings are null or NUL
        // terminated. Its input is null or live, with a null or live
        // buffer, whose decoder is null or live with a null or NUL
        // terminated name.
        unsafe {
            let ctxt = &*self.as_ptr();
            let buffer = ctxt.input.as_ref().and_then(|input| input.buf.as_ref());
            let decoder = buffer.and_then(|buffer| match buffer.encoder.as_ref() {
                Some(decoder) => copy(decoder.name.cast()),
                None => Some(b"UTF-8".to_vec()),
            });
            Outcome {
                well_formed,
                internal_subset,
                version: copy(ctxt.version),
                declared_encoding: copy(ctxt.encoding),
                decoder,
            }
        }
    }

    /// Takes the document the context built (`myDoc`), if any; the context
    /// no longer refers to it.
    fn take_doc(&self) -> Option<Document> {
        // SAFETY: the context is live; `myDoc` is null or a document the
        // context built, which nothing else frees: it becomes owned by the
        // returned `Document` once the context forgets it.
        unsafe {
            let doc = NonNull::new((*self.as_ptr()).myDoc).map(Document);
            (*self.as_ptr()).myDoc = ptr::null_mut();
            doc
        }
    }
}

impl Drop for ParserCtxt {
    fn drop(&mut self) {
        // A document left in the context (not taken by `take_doc`): one the
        // parse was abandoned in, or the one libxml2 builds for the entities
        // of a DTD while parsing with SAX callbacks.
        drop(self.take_doc());
        // SAFETY: the context is owned by `self` and freed only here.
        // `xmlFreeParserCtxt` does not free `myDoc`.
        unsafe { ffi::xmlFreeParserCtxt(self.as_ptr()) }
    }
}

// SAFETY: a parser context (and the document it builds) is owned by one
// `ParserCtxt` and only used through it; libxml2 objects are not tied to
// the thread that created them.
unsafe impl Send for ParserCtxt {}

/// The parser contexts are given chunks with a C `int` size.
fn c_len(buf: &[u8]) -> c_int {
    c_int::try_from(buf.len()).unwrap_or(c_int::MAX)
}

/// How a parse ended, and what the parser read in the XML declaration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// libxml2 read the whole input as a well-formed document: it reported
    /// no error, nothing stopped it, and a [`PushParser`] has a document.
    pub well_formed: bool,
    /// The parser stopped at a document type declaration with an internal
    /// subset (see [`PushParser`]).
    pub internal_subset: bool,
    /// The XML version of the document: the one its XML declaration
    /// gives, or the `1.0` libxml2 takes without a declaration; `None`
    /// when the parser did not get that far. libxml2 reads every `1.x` by
    /// the rules of XML 1.0, with a warning only.
    pub version: Option<Vec<u8>>,
    /// The encoding that the XML declaration names, if it names one that
    /// libxml2 has a decoder for. (When the first bytes of the input show
    /// UTF-8 or UTF-16, libxml2 reads it so whatever the declaration
    /// says, and this is the name of what it read.)
    pub declared_encoding: Option<Vec<u8>>,
    /// The name of the decoder libxml2 read the input with, `UTF-8` when
    /// it read it as it is, without one. libxml2 takes the decoder from
    /// the first bytes of the input (a byte order mark, or `<?xm` in
    /// UTF-16, UCS-4 or EBCDIC), and else from the XML declaration. `None`
    /// when the context no longer has its input.
    pub decoder: Option<Vec<u8>>,
}

/// A push parser building a document.
///
/// Like [`SaxParser`], it refuses a document type declaration with an
/// internal subset (`<!DOCTYPE r [...]>`, an empty one too): it stops
/// there, reads nothing after it, and says so in its [`Outcome`]. The
/// declarations of an internal subset (entities, attribute defaults) make
/// a document say something else to a parser that applies them than to
/// one that does not, and expanding entities costs memory and time. A
/// declaration with an external identifier only is accepted; the external
/// subset is never loaded.
#[derive(Debug)]
pub struct PushParser(ParserCtxt);

/// The callbacks of a [`PushParser`] that replace libxml2's: their `ctx`
/// is the parser context, and the `_private` of its handler table is null
/// or the flag [`PushParser::finish`] reads.
mod document_callbacks {
    use super::*;

    /// Stops the parser and sets the flag of the running `finish`.
    ///
    /// # Safety
    /// `ctx` must be the live context of a [`PushParser`].
    unsafe fn refuse(ctx: *mut c_void) {
        let ctxt = ctx.cast::<ffi::xmlParserCtxt>();
        // SAFETY: the context is live (the caller) and has its own handler
        // table, whose `_private` is null or a `Cell<bool>` that outlives
        // the libxml2 call this callback runs in (see `finish`).
        unsafe {
            if let Some(refused) = (*(*ctxt).sax)._private.cast::<Cell<bool>>().as_ref() {
                refused.set(true);
            }
            ffi::xmlStopParser(ctxt);
        }
    }

    pub(super) unsafe extern "C" fn internal_subset(
        ctx: *mut c_void,
        name: *const u8,
        external_id: *const u8,
        system_id: *const u8,
    ) {
        // SAFETY: libxml2 calls this with the context of the parser, as it
        // would call the function it replaces, `xmlSAX2InternalSubset`.
        unsafe {
            if ParserCtxt::at_internal_subset(ctx.cast()) {
                refuse(ctx);
            } else {
                ffi::xmlSAX2InternalSubset(ctx, name, external_id, system_id);
            }
        }
    }

    // The parser stops at the declaration, so no entity or attribute list
    // declaration is reported. Should a libxml2 report one all the same,
    // it is refused here: these are the declarations that change what the
    // document says.

    pub(super) unsafe extern "C" fn entity_decl(
        ctx: *mut c_void,
        _name: *const u8,
        _type: c_int,
        _public_id: *const u8,
        _system_id: *const u8,
        _content: *mut u8,
    ) {
        // SAFETY: as in `internal_subset`.
        unsafe { refuse(ctx) }
    }

    pub(super) unsafe extern "C" fn attribute_decl(
        ctx: *mut c_void,
        _elem: *const u8,
        _fullname: *const u8,
        _type: c_int,
        _def: c_int,
        _default_value: *const u8,
        tree: *mut ffi::xmlEnumeration,
    ) {
        // SAFETY: as in `internal_subset`; the enumeration is null or
        // owned by this callback, as libxml2 documents.
        unsafe {
            if !tree.is_null() {
                ffi::xmlFreeEnumeration(tree);
            }
            refuse(ctx);
        }
    }
}

impl PushParser {
    /// A parser of `input` (`None` when libxml2 could not create the
    /// parser).
    pub fn new(input: &[u8]) -> Option<Self> {
        let ctxt = ParserCtxt::new(ptr::null_mut(), input, Some(c"body.xml"))?;
        // SAFETY: the context is live; a context created without a handler
        // table has its own copy of libxml2's (null is checked), which only
        // this parser uses.
        unsafe {
            let sax = (*ctxt.as_ptr()).sax.as_mut()?;
            sax.internalSubset = Some(document_callbacks::internal_subset);
            sax.entityDecl = Some(document_callbacks::entity_decl);
            sax.attributeDecl = Some(document_callbacks::attribute_decl);
            sax.externalSubset = None;
        }
        Some(PushParser(ctxt))
    }

    /// Ends the input: how the parse ended, and the document, which may be
    /// a part of the input when it is not well formed.
    pub fn finish(self) -> (Outcome, Option<Document>) {
        let refused = Cell::new(false);
        // SAFETY: the context is live.
        let sax = unsafe { (*self.0.as_ptr()).sax };
        // SAFETY: `sax` is the handler table of the context (`new` checked
        // that it has one); `refused` outlives the libxml2 call, after
        // which the table forgets it.
        unsafe { (*sax)._private = (&raw const refused).cast_mut().cast() };
        let well_formed = self.0.finish();
        // SAFETY: as above.
        unsafe { (*sax)._private = ptr::null_mut() };
        let doc = self.0.take_doc();
        (self.0.outcome(well_formed && doc.is_some(), refused.get()), doc)
    }
}

/// An element that a [`SaxParser`] reports the start of: its name, and the
/// namespace declarations and the attributes of its start tag. What it
/// gives is libxml2's, for the time of the report.
#[derive(Debug)]
pub struct Element<'a> {
    /// The name, without its namespace prefix.
    pub name: &'a [u8],
    /// A prefix and a URI for each namespace declaration.
    namespaces: &'a [[*const u8; 2]],
    /// For each attribute: its name, prefix and namespace URI, and the
    /// start and the end of its value.
    attributes: &'a [[*const u8; 5]],
}

/// A namespace declaration of an [`Element`]: `xmlns="uri"` or
/// `xmlns:prefix="uri"`.
#[derive(Debug, PartialEq, Eq)]
pub struct Namespace<'a> {
    /// `None` for the default namespace.
    pub prefix: Option<&'a [u8]>,
    /// Empty for `xmlns=""`.
    pub uri: &'a [u8],
}

/// An attribute of an [`Element`].
#[derive(Debug, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The namespace prefix of the name, if it has one.
    pub prefix: Option<&'a [u8]>,
    /// The name, without its prefix.
    pub name: &'a [u8],
    /// The value, with its character references and the five entities of
    /// XML resolved.
    pub value: Cow<'a, [u8]>,
}

impl<'a> Element<'a> {
    /// The element of a `startElementNs` callback.
    ///
    /// # Safety
    /// The arguments must be those of the callback, and `'a` must end
    /// before the callback returns: `name` is a NUL terminated string,
    /// `namespaces` points to `nb_namespaces` pairs of strings and
    /// `attributes` to `nb_attributes` times five pointers.
    unsafe fn new(
        name: *const u8,
        nb_namespaces: c_int,
        namespaces: *mut *const u8,
        nb_attributes: c_int,
        attributes: *mut *const u8,
    ) -> Self {
        /// `count` groups of `N` pointers at `first`.
        ///
        /// # Safety
        /// `first` must be null or point to that many pointers, alive
        /// for `'s`.
        unsafe fn groups<'s, const N: usize>(first: *mut *const u8, count: c_int) -> &'s [[*const u8; N]] {
            match usize::try_from(count) {
                // SAFETY: guaranteed by the caller; an array of pointers
                // is laid out as the pointers one after the other.
                Ok(count) if !first.is_null() => unsafe { std::slice::from_raw_parts(first.cast(), count) },
                _ => &[],
            }
        }
        // SAFETY: guaranteed by the caller.
        unsafe {
            Element {
                name: ffi::c_bytes(name),
                namespaces: groups(namespaces, nb_namespaces),
                attributes: groups(attributes, nb_attributes),
            }
        }
    }

    /// The namespace declarations of the start tag, as written.
    pub fn namespaces(&self) -> impl Iterator<Item = Namespace<'a>> {
        self.namespaces.iter().map(|&[prefix, uri]| {
            // SAFETY: each is null or a NUL terminated string of libxml2,
            // alive for `'a` (`new`). libxml2 gives no prefix for the
            // default namespace and no URI for `xmlns=""`.
            unsafe { Namespace { prefix: (!prefix.is_null()).then(|| ffi::c_bytes(prefix)), uri: ffi::c_bytes(uri) } }
        })
    }

    /// The attributes of the start tag, as written.
    pub fn attributes(&self) -> impl Iterator<Item = Attribute<'a>> {
        self.attributes.iter().map(|&[name, prefix, _uri, start, end]| {
            // SAFETY: the name and the prefix are as in `namespaces`. The
            // value is the bytes from `start` to `end`, in one buffer of
            // libxml2 that is alive for `'a` (`new`); it is not NUL
            // terminated.
            unsafe {
                let value = if start.is_null() || end.is_null() {
                    &[]
                } else {
                    std::slice::from_raw_parts(start, usize::try_from(end.offset_from(start)).unwrap_or(0))
                };
                Attribute {
                    prefix: (!prefix.is_null()).then(|| ffi::c_bytes(prefix)),
                    name: ffi::c_bytes(name),
                    value: attribute_value(value),
                }
            }
        })
    }
}

/// The value of an attribute as it is written in the document, from the
/// one libxml2 hands to a SAX handler. A parser that does not substitute
/// entities, as the ones here, gives every character of a value as itself
/// but the `&` (`&amp;` or `&#38;` in the document), which it gives as the
/// five bytes `&#38;`: the `&` is put back. (`&amp;#38;` in the document
/// comes as `&#38;#38;` and is `&#38;`.)
fn attribute_value(raw: &[u8]) -> Cow<'_, [u8]> {
    const AMPERSAND: &[u8] = b"&#38;";
    if !raw.contains(&b'&') {
        return Cow::Borrowed(raw);
    }
    let mut value = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&byte, after)) = rest.split_first() {
        value.push(byte);
        rest = rest.strip_prefix(AMPERSAND).unwrap_or(after);
    }
    Cow::Owned(value)
}

/// What a [`SaxParser`] reports.
pub trait SaxHandler {
    /// An element starts. Returns `false` to stop the parser.
    fn start_element(&mut self, element: &Element<'_>) -> bool;
    /// The innermost open element ends. Returns `false` to stop the
    /// parser.
    fn end_element(&mut self) -> bool;
    /// Text, possibly in several pieces.
    fn characters(&mut self, text: &[u8]);
    /// A reference to the entity `name` in the text of an element or in
    /// the value of an attribute, which the parser does not resolve (see
    /// [`SaxParser`]): the text or the value comes without it.
    fn unresolved_entity(&mut self, name: &[u8]);
}

/// The handler of the running libxml2 call, as the SAX callbacks receive
/// it (`userData`), with the context to stop.
struct SaxCall<'a> {
    handler: &'a mut dyn SaxHandler,
    ctxt: *mut ffi::xmlParserCtxt,
    /// The parser was stopped at an internal subset.
    internal_subset: bool,
}

impl SaxCall<'_> {
    /// Stops the parser at an internal subset.
    fn refuse_internal_subset(&mut self) {
        self.internal_subset = true;
        // SAFETY: the context is live for as long as the call (`finish`).
        unsafe { ffi::xmlStopParser(self.ctxt) };
    }
}

/// A push parser reporting elements to a [`SaxHandler`] (no document).
/// It stops at an internal subset, as a [`PushParser`] does.
///
/// It knows the five entities of XML (`&lt;`, `&amp;`, ...) and character
/// references, and no other entity: none can be declared without an
/// internal subset, and the external one is not loaded. libxml2 refuses a
/// reference to another entity as not well formed, unless the document
/// type declaration has an external identifier: the entity could be
/// declared there, so libxml2 goes on without its text. Such a reference
/// is reported to the handler (`unresolved_entity`).
///
/// Fields drop in declaration order: the context goes before the SAX
/// handler table it refers to.
#[derive(Debug)]
pub struct SaxParser {
    ctxt: ParserCtxt,
    _callbacks: Box<ffi::xmlSAXHandler>,
}

// SAFETY: the context and the callback table are owned by the parser and
// only used through it; the table is never changed after creation (its
// pointers are function pointers and nulls), and libxml2 objects are not
// tied to the thread that created them.
unsafe impl Send for SaxParser {}

impl SaxParser {
    /// A parser of `input`; nothing is reported before
    /// [`Self::finish`] (`None` when libxml2 could not create the parser).
    pub fn new(input: &[u8]) -> Option<Self> {
        unsafe extern "C" fn start(
            user_data: *mut c_void,
            name: *const u8,
            _prefix: *const u8,
            _uri: *const u8,
            nb_namespaces: c_int,
            namespaces: *mut *const u8,
            nb_attributes: c_int,
            _nb_defaulted: c_int,
            attributes: *mut *const u8,
        ) {
            // SAFETY: `user_data` is null or the `SaxCall` of the running
            // `SaxParser::finish`, whose context is live; the other
            // arguments are libxml2's for a `startElementNs` callback, and
            // the element made of them is not kept after it.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut() {
                    let element = Element::new(name, nb_namespaces, namespaces, nb_attributes, attributes);
                    if !call.handler.start_element(&element) {
                        ffi::xmlStopParser(call.ctxt);
                    }
                }
            }
        }
        unsafe extern "C" fn end(user_data: *mut c_void, _name: *const u8, _prefix: *const u8, _uri: *const u8) {
            // SAFETY: as in `start`.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut()
                    && !call.handler.end_element()
                {
                    ffi::xmlStopParser(call.ctxt);
                }
            }
        }
        unsafe extern "C" fn characters(user_data: *mut c_void, ch: *const u8, len: c_int) {
            // SAFETY: as in `start`; libxml2 passes `len` valid bytes at `ch`.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut() {
                    let text =
                        if ch.is_null() || len <= 0 { &[][..] } else { std::slice::from_raw_parts(ch, len as usize) };
                    call.handler.characters(text);
                }
            }
        }
        unsafe extern "C" fn internal_subset(
            user_data: *mut c_void,
            _name: *const u8,
            _external_id: *const u8,
            _system_id: *const u8,
        ) {
            // SAFETY: as in `start`; the context of the call is live.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut()
                    && ParserCtxt::at_internal_subset(call.ctxt)
                {
                    call.refuse_internal_subset();
                }
            }
        }
        // As for a `PushParser`: no declaration is reported after the
        // parser stopped, and one that is reported all the same is refused.
        unsafe extern "C" fn entity_decl(
            user_data: *mut c_void,
            _name: *const u8,
            _type: c_int,
            _public_id: *const u8,
            _system_id: *const u8,
            _content: *mut u8,
        ) {
            // SAFETY: as in `start`.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut() {
                    call.refuse_internal_subset();
                }
            }
        }
        unsafe extern "C" fn attribute_decl(
            user_data: *mut c_void,
            _elem: *const u8,
            _fullname: *const u8,
            _type: c_int,
            _def: c_int,
            _default_value: *const u8,
            tree: *mut ffi::xmlEnumeration,
        ) {
            // SAFETY: as in `start`; the enumeration is null or owned by
            // this callback, as libxml2 documents.
            unsafe {
                if !tree.is_null() {
                    ffi::xmlFreeEnumeration(tree);
                }
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut() {
                    call.refuse_internal_subset();
                }
            }
        }
        /// libxml2 asks for every entity that is not one of the five of
        /// XML. None is known.
        unsafe extern "C" fn get_entity(user_data: *mut c_void, name: *const u8) -> *mut c_void {
            // SAFETY: as in `start`.
            unsafe {
                if let Some(call) = user_data.cast::<SaxCall<'_>>().as_mut() {
                    call.handler.unresolved_entity(ffi::c_bytes(name));
                }
            }
            ptr::null_mut()
        }
        let mut callbacks = Box::new(ffi::xmlSAXHandler::zeroed());
        callbacks.initialized = ffi::XML_SAX2_MAGIC;
        callbacks.getEntity = Some(get_entity);
        callbacks.internalSubset = Some(internal_subset);
        callbacks.entityDecl = Some(entity_decl);
        callbacks.attributeDecl = Some(attribute_decl);
        callbacks.startElementNs = Some(start);
        callbacks.endElementNs = Some(end);
        callbacks.characters = Some(characters);
        let ctxt = ParserCtxt::new(&mut *callbacks, input, None)?;
        // No `SaxCall` outside `finish` (libxml2's default `userData` is the
        // context itself, which the default handlers of a document building
        // parser need, but these callbacks do not).
        // SAFETY: the context is live.
        unsafe { (*ctxt.as_ptr()).userData = ptr::null_mut() };
        Some(SaxParser { ctxt, _callbacks: callbacks })
    }

    /// Ends the input, reporting it to `handler`: how the parse ended.
    pub fn finish(self, handler: &mut dyn SaxHandler) -> Outcome {
        let ctxt = self.ctxt.as_ptr();
        let mut call = SaxCall { handler, ctxt, internal_subset: false };
        // The handler is the context's `userData` for the libxml2 call and
        // not after it, so the callbacks never see a dangling pointer.
        // SAFETY: the context is live; `call` outlives the libxml2 call,
        // after which `userData` is cleared again.
        unsafe { (*ctxt).userData = (&raw mut call).cast() };
        let well_formed = self.ctxt.finish();
        // SAFETY: as above.
        unsafe { (*ctxt).userData = ptr::null_mut() };
        self.ctxt.outcome(well_formed, call.internal_subset)
    }
}

/// An owned libxml2 document, freed on drop.
#[derive(Debug)]
pub struct Document(NonNull<ffi::xmlDoc>);

impl Drop for Document {
    fn drop(&mut self) {
        // SAFETY: the document is owned by `self` and freed only here.
        unsafe { ffi::xmlFreeDoc(self.0.as_ptr()) }
    }
}

// SAFETY: a document is owned by one `Document`; it is only read through
// `&self` (XPath, validation), which libxml2 allows from any thread.
unsafe impl Send for Document {}

/// Why an XPath expression gave no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XPathError {
    /// libxml2 could not create an XPath context.
    Context,
    /// The namespace at this index of the list could not be registered.
    Namespace(usize),
    /// The expression could not be evaluated.
    Eval,
}

impl Document {
    fn as_ptr(&self) -> *mut ffi::xmlDoc {
        self.0.as_ptr()
    }

    /// The content of the nodes `expr` selects, with the `(prefix, href)`
    /// namespaces registered.
    pub fn xpath(&self, expr: &[u8], namespaces: &[(&[u8], &[u8])]) -> Result<Vec<Vec<u8>>, XPathError> {
        /// Frees the XPath context on every return path.
        struct Ctx(*mut ffi::xmlXPathContext);
        impl Drop for Ctx {
            fn drop(&mut self) {
                // SAFETY: created by xmlXPathNewContext and freed once.
                unsafe { ffi::xmlXPathFreeContext(self.0) };
            }
        }
        // SAFETY: the document is live.
        let ctx = unsafe { ffi::xmlXPathNewContext(self.as_ptr()) };
        if ctx.is_null() {
            return Err(XPathError::Context);
        }
        let ctx = Ctx(ctx);
        for (i, (prefix, href)) in namespaces.iter().enumerate() {
            let (prefix, href) = (c_string(prefix), c_string(href));
            // SAFETY: the context is live; prefix and URI are NUL
            // terminated (libxml2 copies them).
            let rc = unsafe { ffi::xmlXPathRegisterNs(ctx.0, prefix.as_ptr().cast(), href.as_ptr().cast()) };
            if rc != 0 {
                return Err(XPathError::Namespace(i));
            }
        }
        let expr = c_string(expr);
        // SAFETY: the expression is NUL terminated and the context live.
        let obj = unsafe { ffi::xmlXPathEvalExpression(expr.as_ptr().cast(), ctx.0) };
        if obj.is_null() {
            return Err(XPathError::Eval);
        }
        let mut out = Vec::new();
        // SAFETY: `obj` is a live XPath object; its node set (when it has
        // one) holds `nodeNr` valid node pointers into the document. Node
        // contents are copies freed with xmlFree. The object is freed once,
        // after the last use.
        unsafe {
            let nodes = (*obj).nodesetval;
            if !nodes.is_null() {
                let nr = usize::try_from((*nodes).nodeNr).unwrap_or(0);
                for i in 0..nr {
                    let content = ffi::xmlNodeGetContent(*(*nodes).nodeTab.add(i));
                    if !content.is_null() {
                        out.push(ffi::c_bytes(content).to_vec());
                        ffi::xml_free(content.cast());
                    }
                }
            }
            ffi::xmlXPathFreeObject(obj);
        }
        Ok(out)
    }

    /// Validates the document against `dtd`: `None` when no validation
    /// context could be created, otherwise whether the document is valid.
    /// The validator's messages go to `log`.
    pub fn validate_dtd(&self, dtd: &Dtd, log: &mut dyn FnMut(Message<'_>)) -> Option<bool> {
        // SAFETY: plain constructor; the context starts without callbacks.
        let cvp = unsafe { ffi::xmlNewValidCtxt() };
        if cvp.is_null() {
            return None;
        }
        // With no callbacks in the validation context, libxml2 reports to
        // the thread's structured error handler: pointed at `log` for the
        // duration of the validation, then restored.
        let mut sink: Sink<'_> = log;
        // SAFETY: cvp, the document and the DTD are live; the handler
        // context is `sink`, alive for the whole validation; the previous
        // handler is restored before returning; cvp is freed once.
        let valid = unsafe {
            let prev_handler = *ffi::__xmlStructuredError();
            let prev_ctx = *ffi::__xmlStructuredErrorContext();
            ffi::xmlSetStructuredErrorFunc((&mut sink as *mut Sink<'_>).cast(), Some(deliver));
            let valid = ffi::xmlValidateDtd(cvp, self.as_ptr(), dtd.0.as_ptr());
            ffi::xmlSetStructuredErrorFunc(prev_ctx, prev_handler);
            ffi::xmlFreeValidCtxt(cvp);
            valid
        };
        Some(valid != 0)
    }

    /// Validates the document against `schema`: `None` when no validation
    /// context could be created, otherwise whether the document is valid.
    /// The validator's messages go to `log`.
    pub fn validate_schema(&self, schema: &Schema, log: &mut dyn FnMut(Message<'_>)) -> Option<bool> {
        // SAFETY: the schema is live (owned by `schema`).
        let valid_ctx = unsafe { ffi::xmlSchemaNewValidCtxt(schema.0.as_ptr()) };
        if valid_ctx.is_null() {
            return None;
        }
        let mut sink: Sink<'_> = log;
        // SAFETY: the validation context is live and freed exactly once,
        // after the validation; its error context is `sink`, alive until
        // then; the document is live.
        let rc = unsafe {
            ffi::xmlSchemaSetValidStructuredErrors(valid_ctx, Some(deliver), (&mut sink as *mut Sink<'_>).cast());
            let rc = ffi::xmlSchemaValidateDoc(valid_ctx, self.as_ptr());
            ffi::xmlSchemaFreeValidCtxt(valid_ctx);
            rc
        };
        Some(rc == 0)
    }
}

/// Whether this thread's parsers may load external entities, as
/// [`allow_external_entities`] last set it (they may until it is called):
/// whether [`Dtd::load`] and [`Schema::load`] can read their file.
pub fn external_entities_allowed() -> bool {
    EXTERNAL_ENTITIES.get()
}

/// A parsed XML schema, freed on drop.
#[derive(Debug)]
pub struct Schema(NonNull<ffi::xmlSchema>);

impl Schema {
    /// Parses the schema in `file`; the messages of loading it go to
    /// `load_log`.
    pub fn load(file: &str, load_log: &mut dyn FnMut(Message<'_>)) -> Result<Schema, SchemaError> {
        init_parser();
        let file = c_string(file.as_bytes());
        // SAFETY: the file name is NUL terminated.
        let parser = unsafe { ffi::xmlSchemaNewParserCtxt(file.as_ptr()) };
        if parser.is_null() {
            return Err(SchemaError::Load);
        }
        let mut load_sink: Sink<'_> = load_log;
        // SAFETY: `parser` is live and freed exactly once, after parsing;
        // its error context is `load_sink`, alive until then. The schema
        // does not refer to the parser context.
        let schema = unsafe {
            ffi::xmlSchemaSetParserStructuredErrors(parser, Some(deliver), (&mut load_sink as *mut Sink<'_>).cast());
            let schema = ffi::xmlSchemaParse(parser);
            ffi::xmlSchemaFreeParserCtxt(parser);
            schema
        };
        NonNull::new(schema).map(Schema).ok_or(SchemaError::Parse)
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        // SAFETY: returned by xmlSchemaParse and freed once.
        unsafe { ffi::xmlSchemaFree(self.0.as_ptr()) };
    }
}

// SAFETY: a schema is owned by one `Schema` and libxml2 does not tie it to
// the thread that parsed it (its dictionary's reference count is
// protected by libxml2's own lock). It is not `Sync`: callers that share
// one between threads validate with it under a lock.
unsafe impl Send for Schema {}

/// An owned DTD, freed on drop.
#[derive(Debug)]
pub struct Dtd(NonNull<ffi::xmlDtd>);

// SAFETY: a DTD is owned by one `Dtd` and libxml2 does not tie it to the
// thread that parsed it. It is not `Sync`: validating with it builds the
// content models of its element declarations, so callers that share one
// between threads validate with it under a lock.
unsafe impl Send for Dtd {}

impl Dtd {
    /// `xmlParseDTD` of the file (`None` when it cannot be loaded).
    pub fn load(file: &str) -> Option<Self> {
        let file = c_string(file.as_bytes());
        // SAFETY: the system id is NUL terminated; the result is owned by
        // the returned `Dtd`.
        NonNull::new(unsafe { ffi::xmlParseDTD(ptr::null(), file.as_ptr().cast()) }).map(Dtd)
    }
}

impl Drop for Dtd {
    fn drop(&mut self) {
        // SAFETY: returned by xmlParseDTD and freed once.
        unsafe { ffi::xmlFreeDtd(self.0.as_ptr()) };
    }
}

/// Why a schema could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    /// No schema parser could be created (the file cannot be read).
    Load,
    /// The schema could not be parsed.
    Parse,
}

/// A NUL terminated copy of `s`, cut at its first NUL byte (libxml2 takes
/// C strings, which cannot hold one).
fn c_string(s: &[u8]) -> CString {
    CString::new(s.split(|&c| c == 0).next().unwrap_or_default()).expect("no NUL byte")
}
