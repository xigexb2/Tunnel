//! Request bodies: the first byte picks the body processor (URL-encoded,
//! JSON, XML, multipart with the boundary `XyZ`, XML parsed into `ARGS`)
//! and whether uploaded files are saved, the rest is the body, appended in
//! pieces of the size the second byte gives.
//!
//! Saved uploads are written to `modsecurity-fuzz-uploads` under the
//! system's temporary directory, and deleted when their transaction ends
//! (`SecUploadKeepFiles Off`).

use modsecurity::ModSecurity;
use modsecurity::Transaction;
use modsecurity::{Rules, RulesBuilder, ServerLogFormat};

const RULES: &str = "SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 131072
SecRequestBodyNoFilesLimit 131072
SecArgumentsLimit 500
SecRequestBodyJsonDepthLimit 64
SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)^application/json\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"
SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)^text/xml\" \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"
SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)^application/xml\" \"id:6,phase:1,pass,nolog,ctl:requestBodyProcessor=XML,ctl:parseXmlIntoArgs=On\"
SecRule ARGS|ARGS_NAMES|XML:/*|XML://@*|FILES|FILES_NAMES|FILES_SIZES|FILES_COMBINED_SIZE|FILES_TMPNAMES|FILES_TMP_CONTENT|MULTIPART_PART_HEADERS|MULTIPART_NAME|MULTIPART_FILENAME|REQUEST_BODY \"@rx .\" \"id:3,phase:2,pass,log,t:none\"
SecRule REQBODY_ERROR|REQBODY_PROCESSOR_ERROR|MULTIPART_STRICT_ERROR|MULTIPART_UNMATCHED_BOUNDARY|MULTIPART_BOUNDARY_QUOTED|MULTIPART_BOUNDARY_WHITESPACE|MULTIPART_DATA_BEFORE|MULTIPART_DATA_AFTER|MULTIPART_HEADER_FOLDING|MULTIPART_LF_LINE|MULTIPART_MISSING_SEMICOLON|MULTIPART_INVALID_QUOTING|MULTIPART_INVALID_PART|MULTIPART_INVALID_HEADER_FOLDING|MULTIPART_FILE_LIMIT_EXCEEDED|MULTIPART_CRLF_LF_LINES \"!@eq 0\" \"id:4,phase:2,pass,log,msg:'%{REQBODY_ERROR_MSG}'\"
SecRule &ARGS \"@gt 0\" \"id:5,phase:2,pass,log\"
";

const CONTENT_TYPES: &[&[u8]] = &[
    b"application/x-www-form-urlencoded",
    b"application/json",
    b"text/xml",
    b"multipart/form-data; boundary=XyZ",
    // XML, also parsed into ARGS.
    b"application/xml",
];

/// The engine, and the rules without and with saved uploads.
struct Engine {
    ms: ModSecurity,
    rules: [Rules; 2],
}

thread_local! {
    static ENGINE: &'static Engine = {
        let mut ms = ModSecurity::new();
        ms.set_server_log_cb(ServerLogFormat::Text, Box::new(|_, _| {}));
        let mut plain = RulesBuilder::new();
        plain.load(RULES).expect("the fuzz rules load");
        // Two files at most, so that the limit is reached.
        let dir = std::env::temp_dir().join("modsecurity-fuzz-uploads");
        std::fs::create_dir_all(&dir).expect("the upload directory");
        let uploads = format!(
            "SecUploadDir {}\nSecTmpSaveUploadedFiles On\nSecUploadKeepFiles Off\nSecUploadFileLimit 2\n",
            dir.display()
        );
        let mut saving = RulesBuilder::new();
        saving.load(&format!("{RULES}{uploads}")).expect("the fuzz rules with uploads load");
        Box::leak(Box::new(Engine { ms, rules: [plain.build(), saving.build()] }))
    };
}

/// Runs one input.
pub fn run(data: &[u8]) {
    let [kind, piece, body @ ..] = data else { return };
    let kind = usize::from(*kind);
    let content_type = CONTENT_TYPES[kind % CONTENT_TYPES.len()];
    let saves_uploads = kind / CONTENT_TYPES.len() % 2;
    let piece = usize::from(*piece).max(1);
    ENGINE.with(|engine| {
        let mut t = Transaction::new(&engine.ms, &engine.rules[saves_uploads], None);
        t.process_connection("10.0.0.7", 12345, "10.0.0.1", 80);
        t.process_uri(b"/upload", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", content_type);
        t.add_request_header(b"Content-Length", body.len().to_string().as_bytes());
        t.process_request_headers();
        for chunk in body.chunks(piece) {
            t.append_request_body(chunk);
        }
        t.process_request_body();
        let _ = t.intervention();
        t.process_logging();
    });
}
