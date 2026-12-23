//! The request body of a transaction: which processor parses it
//! (`modsecurity-body` has them) and what is reported about it, and the
//! transaction as the context of those processors (where their variables
//! go, the settings they read).

use std::ops::Range;

use crate::transaction::arguments::ArgumentOrigin;
use crate::transaction::sanitize::ParsedBody;
use crate::transaction::{BodyDirection, BodyProcessor, Transaction};
use crate::variables::variable_origin::VariableOrigin;
use modsecurity_body::json;
use modsecurity_body::multipart::{self, Entries, Flag, Uploads};

impl Transaction<'_> {
    /// The processor of the request body: the one a rule chose with
    /// `ctl:requestBodyProcessor`, or the one of the Content-Type. `None`:
    /// nothing is known about the body, and it is not parsed.
    fn request_body_processor(&self) -> Option<BodyProcessor> {
        self.body.chosen.or(self.body.from_content_type)
    }

    /// Parses the request body with its processor, and sets `REQBODY_ERROR`
    /// and the variables that go with it.
    pub(super) fn parse_request_body(&mut self) {
        // A body over `SecRequestBodyNoFilesLimit` is reported and not
        // parsed (a multipart body is measured without its files, once
        // parsed).
        let over_limit = self.request_body_over_no_files_limit();
        match self.request_body_processor() {
            Some(BodyProcessor::Xml | BodyProcessor::Json) if over_limit => {}
            Some(BodyProcessor::Xml) => {
                self.body.parsed = Some(ParsedBody::Xml);
                let result = self.parse_xml_body();
                self.set_reqbody_result("XML parsing error: ", result);
            }
            Some(BodyProcessor::Json) => {
                self.body.parsed = Some(ParsedBody::Json);
                // An empty body is not an error.
                let result =
                    self.parse_json_body().or_else(|e| if self.http.request_body.is_empty() { Ok(()) } else { Err(e) });
                self.set_reqbody_result("JSON parsing error: ", result);
            }
            Some(BodyProcessor::Multipart) => self.parse_multipart_body(),
            Some(BodyProcessor::UrlEncoded) => {
                self.vars.offset += 1;
                if !over_limit {
                    self.body.parsed = Some(ParsedBody::UrlEncoded);
                    let off = self.vars.offset;
                    self.read_request_body(|t, body| t.extract_arguments(ArgumentOrigin::Post, body, off));
                }
            }
            None => self.set_reqbody_result("", Ok(())),
        }
    }

    /// Whether the body is larger than `SecRequestBodyNoFilesLimit`, for
    /// the bodies without files (URL-encoded, JSON, XML). Reports it.
    fn request_body_over_no_files_limit(&mut self) -> bool {
        let body = &self.body;
        if body.from_content_type != Some(BodyProcessor::UrlEncoded) && body.chosen.is_none() {
            return false;
        }
        match self.rules.properties.settings.request_body_no_files_limit {
            Some(limit) if self.http.request_body.len() as u64 > limit => {
                self.set_reqbody_over_no_files_limit(limit);
                true
            }
            _ => false,
        }
    }

    /// Reports a body (without its files) over `SecRequestBodyNoFilesLimit`.
    fn set_reqbody_over_no_files_limit(&mut self, limit: u64) {
        self.vars.reqbody_error.set_flag(true, 0);
        self.vars.reqbody_error_msg.set(b"Request body excluding files is bigger than the maximum expected.", 0);
        self.set_body_over_limit(BodyDirection::Request);
        crate::ms_dbg!(self, 5, "Request body excluding files is bigger than the maximum expected. Limit: {}", limit);
    }

    /// Sets `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR` from the result
    /// of a processor; the error messages are `prefix` and the error.
    fn set_reqbody_result(&mut self, prefix: &str, result: Result<(), String>) {
        let off = self.vars.offset;
        match result {
            Ok(()) => {
                self.vars.reqbody_error.set_flag(false, off);
                self.vars.reqbody_processor_error.set_flag(false, off);
            }
            Err(error) => {
                let msg = format!("{}{}", prefix, error);
                self.vars.reqbody_error.set_flag(true, off);
                self.vars.reqbody_processor_error.set_flag(true, off);
                self.vars.reqbody_error_msg.set(msg.as_bytes(), off);
                self.vars.reqbody_processor_error_msg.set(msg.as_bytes(), off);
            }
        }
    }

    fn parse_xml_body(&mut self) -> Result<(), String> {
        use modsecurity_body::xml::{ParseXmlIntoArgs, Settings, Xml};
        let settings = Settings {
            external_entities: self.rules.properties.settings.xml_external_entity == Some(true),
            into_args: self.ctl.parse_xml_into_args.unwrap_or(ParseXmlIntoArgs::Off),
        };
        let (xml, result) = self.read_request_body(|t, body| Xml::parse(t, settings, body));
        self.body.xml = Some(xml);
        result
    }

    fn parse_json_body(&mut self) -> Result<(), String> {
        let max_depth = self.rules.properties.settings.request_body_json_depth_limit;
        self.read_request_body(|t, body| {
            json::parse(body, max_depth, |key, value| t.add_argument(ArgumentOrigin::Json, key, value, 0))
        })
    }

    /// Gives the request body to a processor, which writes to the
    /// transaction while it reads it.
    fn read_request_body<T>(&mut self, read: impl FnOnce(&mut Self, &[u8]) -> T) -> T {
        let body = std::mem::take(&mut self.http.request_body);
        let result = read(self, &body);
        self.http.request_body = body;
        result
    }

    /// Parses a `multipart/form-data` body and reports its result: an
    /// error of the parser, form data (the body without its files) over
    /// `SecRequestBodyNoFilesLimit`, or form fields over
    /// `SecArgumentsLimit`.
    fn parse_multipart_body(&mut self) {
        let Some(content_type) = self.vars.request_headers.resolve_first(b"Content-Type") else {
            return self.set_reqbody_result("", Ok(()));
        };
        let no_files_limit = self.rules.properties.settings.request_body_no_files_limit;
        let settings = multipart::Settings {
            uploads: self.uploads(),
            no_files_limit: no_files_limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)),
        };
        let parsed = self.read_request_body(|t, body| multipart::parse(t, settings, &content_type, body));
        self.body.upload_files = parsed.tmp_files;
        if parsed.file_names_differ {
            self.collections.tx.set(b"MSC_MULTIPART_FILENAME_MISMATCH", b"1");
            crate::ms_dbg!(self, 4, "Set TX.MSC_MULTIPART_FILENAME_MISMATCH to 1");
        }
        self.body.parsed = Some(ParsedBody::Multipart { base: self.multipart_body_offset() });

        match (parsed.error, no_files_limit) {
            (Some(error), _) => self.set_reqbody_result("Multipart parsing error: ", Err(error)),
            (None, Some(limit)) if parsed.no_files_length as u64 > limit => self.set_reqbody_over_no_files_limit(limit),
            // The names of the parts in `MULTIPART_PART_HEADERS` have a
            // limit of their own when the body without its files has
            // none; the parser said so in the debug log.
            (None, None) if parsed.part_header_names_over_limit => {
                self.set_reqbody_over_no_files_limit(multipart::PART_HEADER_NAMES_LIMIT as u64);
            }
            // Form fields that are in no `ARGS`: the rules did not see
            // them, so the body is in error, for a rule on
            // `REQBODY_ERROR` to refuse the request.
            (None, _) if parsed.fields_refused => {
                let limit = self.rules.properties.settings.arguments_limit.unwrap_or_default();
                let error = "SecArgumentsLimit exceeded";
                crate::ms_dbg!(
                    self,
                    4,
                    "Request body error: {} ({}), multipart form fields were skipped",
                    error,
                    limit
                );
                self.set_reqbody_result("", Err(error.into()));
            }
            (None, _) => self.set_reqbody_result("", Ok(())),
        }
    }

    /// Whether the request body is kept for the rules: with the rule
    /// engine on or detecting, and access to the request body. For a
    /// connector, once the request headers are given: a body that is not
    /// kept need not be read from where the server has it.
    pub fn request_body_is_inspected(&self) -> bool {
        self.rules_run() && self.has_request_body_access()
    }

    /// Whether the rules are given the request body: `SecRequestBodyAccess`,
    /// unless a rule changed it with `ctl:requestBodyAccess`.
    pub(super) fn has_request_body_access(&self) -> bool {
        self.ctl.request_body_access.or(self.rules.properties.settings.request_body_access) != Some(false)
    }

    /// [`Self::has_request_body_access`], said in the debug log: for the
    /// request body phase.
    pub(super) fn request_body_access(&self) -> bool {
        if self.rules.properties.settings.request_body_access == Some(false) {
            if self.ctl.request_body_access != Some(true) {
                crate::ms_dbg!(self, 4, "Request body processing is disabled");
                return false;
            }
            crate::ms_dbg!(
                self,
                4,
                "Request body processing is disabled, but enabled to this transaction due to ctl:requestBodyAccess action"
            );
        } else if self.ctl.request_body_access == Some(false) {
            crate::ms_dbg!(
                self,
                4,
                "Request body processing is enabled, but disabled to this transaction due to ctl:requestBodyAccess action"
            );
            return false;
        }
        true
    }

    /// Sets `FULL_REQUEST` and its length: the request line, an empty
    /// line, the headers (`name: value`, a line each), an empty line and
    /// the body, which is the layout of ModSecurity 2. The body is the one
    /// kept for the rules: none without access to the request body, and
    /// then the request line and the headers are still there for a rule on
    /// the whole request or on its size.
    pub(super) fn set_full_request(&mut self) {
        let (line, headers, body) =
            (self.vars.request_line.value(), &self.vars.request_headers, &self.http.request_body);
        let headers_len: usize = headers.iter().map(|(name, value)| name.len() + value.value().len() + 3).sum();
        let mut full_request = Vec::with_capacity(line.len() + 2 + headers_len + 1 + body.len());
        full_request.extend_from_slice(line);
        full_request.extend_from_slice(b"\n\n");
        for (name, value) in headers.iter() {
            full_request.extend_from_slice(name);
            full_request.extend_from_slice(b": ");
            full_request.extend_from_slice(value.value());
            full_request.push(b'\n');
        }
        full_request.push(b'\n');
        full_request.extend_from_slice(body);
        let off = self.vars.offset;
        self.vars.full_request.set(&full_request, off);
        self.vars.full_request_length.set(full_request.len().to_string().as_bytes(), off);
    }

    /// Sets `REQUEST_BODY` and its length.
    pub(super) fn set_request_body_variables(&mut self) {
        let off = self.vars.offset;
        if !self.http.request_body.is_empty() {
            self.vars.request_body.set(&self.http.request_body, off);
            self.vars.request_body_length.set_with_len(
                self.http.request_body.len().to_string().as_bytes(),
                off,
                self.http.request_body.len(),
            );
        }
    }
}

impl multipart::Context for Transaction<'_> {
    fn set(&mut self, flag: Flag, value: &[u8]) {
        let offset = self.vars.offset;
        self.flag(flag).set(value, offset);
    }

    fn add(&mut self, entries: Entries, key: &[u8], value: &[u8], at: Range<usize>) {
        let origin = self.multipart_origin(at);
        self.entries(entries).set_with_len(key, value, origin.offset, origin.length);
    }

    fn add_field(&mut self, name: &[u8], value: &[u8], name_at: usize, value_at: usize) -> bool {
        // As an argument like those of the other bodies, so the limit of
        // arguments and `ARGS_COMBINED_SIZE` count it.
        let base = self.multipart_body_offset();
        self.add_argument_at(ArgumentOrigin::Multipart, name, value, base + name_at, base + value_at)
    }

    fn set_files_combined_size(&mut self, size: usize, at: Range<usize>) {
        // The size comes from every file: each adds its origin.
        let origin = self.multipart_origin(at);
        self.vars.files_combined_size.set_adding_origins(size.to_string().as_bytes(), [origin]);
    }

    fn upload_file_prefix(&self) -> String {
        let time = crate::utils::system::strftime_local(crate::utils::system::now(), "/%Y%m%d-%H%M%S");
        let directory = self.rules.properties.settings.upload_directory.as_deref().unwrap_or_default();
        format!("{}{}-{}", directory, time, self.id_in_file_name())
    }
}

impl Transaction<'_> {
    /// The upload settings of the configuration.
    fn uploads(&self) -> Uploads {
        let settings = &self.rules.properties.settings;
        Uploads {
            keep_files: settings.upload_keep_files,
            tmp_save_files: settings.tmp_save_uploaded_files,
            file_limit: settings.upload_file_limit.unwrap_or(0),
            file_mode: settings.upload_file_mode.unwrap_or(0),
        }
    }

    /// Where a multipart body starts, as the origins of the variables
    /// count.
    fn multipart_body_offset(&self) -> usize {
        self.vars.offset + 1
    }

    /// The origin of what is at `at` in a multipart body.
    fn multipart_origin(&self, at: Range<usize>) -> VariableOrigin {
        VariableOrigin { offset: self.multipart_body_offset() + at.start, length: at.len() }
    }

    /// The variable of a multipart [`Flag`].
    fn flag(&mut self, flag: Flag) -> &mut crate::variables::single::SingleVariable {
        let v = &mut self.vars;
        match flag {
            Flag::MultipartBoundaryQuoted => &mut v.multipart_boundary_quoted,
            Flag::MultipartBoundaryWhiteSpace => &mut v.multipart_boundary_white_space,
            Flag::MultipartCrlfLfLines => &mut v.multipart_crlf_lf_lines,
            Flag::MultipartDataAfter => &mut v.multipart_data_after,
            Flag::MultipartDataBefore => &mut v.multipart_data_before,
            Flag::MultipartDuplicatePartHeader => &mut v.multipart_duplicate_part_header,
            Flag::MultipartFileLimitExceeded => &mut v.multipart_file_limit_exceeded,
            Flag::MultipartHeaderFolding => &mut v.multipart_header_folding,
            Flag::MultipartInvalidHeaderFolding => &mut v.multipart_invalid_header_folding,
            Flag::MultipartInvalidPart => &mut v.multipart_invalid_part,
            Flag::MultipartInvalidQuoting => &mut v.multipart_invalid_quoting,
            Flag::MultipartLfLine => &mut v.multipart_lf_line,
            Flag::MultipartMissingSemicolon => &mut v.multipart_missing_semicolon,
            Flag::MultipartStrictError => &mut v.multipart_strict_error,
            Flag::MultipartUnmatchedBoundary => &mut v.multipart_unmatched_boundary,
        }
    }

    /// The variable of multipart [`Entries`].
    fn entries(&mut self, entries: Entries) -> &mut crate::variables::multi::MultiVariable {
        let v = &mut self.vars;
        match entries {
            Entries::Files => &mut v.files,
            Entries::FilesNames => &mut v.files_names,
            Entries::FilesSizes => &mut v.files_sizes,
            Entries::FilesTmpContent => &mut v.files_tmp_content,
            Entries::FilesTmpNames => &mut v.files_tmp_names,
            Entries::MultipartFileName => &mut v.multipart_file_name,
            Entries::MultipartFileNameCharset => &mut v.multipart_file_name_charset,
            Entries::MultipartFileNameLanguage => &mut v.multipart_file_name_language,
            Entries::MultipartName => &mut v.multipart_name,
            Entries::MultipartPartHeaders => &mut v.multipart_part_headers,
        }
    }
}

impl modsecurity_body::xml::Context for Transaction<'_> {
    fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool {
        Transaction::add_argument(self, ArgumentOrigin::Xml, name, value, 0)
    }
}

/// The body processors through a transaction (each is tested alone in the
/// `modsecurity-body` crate).
#[cfg(test)]
pub(crate) mod tests {
    mod json;
    pub(crate) mod multipart;
    mod xml;
}
