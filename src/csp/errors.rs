use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

pub const ATPROTO_ERROR_NAMESPACE: &str = "atproto-space";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CspErrorCode {
    NotFound = 1001,
    AlreadyExists = 1002,
    PermissionDenied = 1003,
    ReadOnly = 1004,
    UnsupportedSpecVersion = 1005,
    InvalidSubmission = 1006,
    PreconditionFailed = 1007,
    InvalidStoredData = 1008,
    Unavailable = 1009,
    Unauthenticated = 1010,
    Deleted = 1011,
    Revoked = 1012,
}

impl CspErrorCode {
    pub fn from_i64(code: i64) -> Option<Self> {
        match code {
            1001 => Some(Self::NotFound),
            1002 => Some(Self::AlreadyExists),
            1003 => Some(Self::PermissionDenied),
            1004 => Some(Self::ReadOnly),
            1005 => Some(Self::UnsupportedSpecVersion),
            1006 => Some(Self::InvalidSubmission),
            1007 => Some(Self::PreconditionFailed),
            1008 => Some(Self::InvalidStoredData),
            1009 => Some(Self::Unavailable),
            1010 => Some(Self::Unauthenticated),
            1011 => Some(Self::Deleted),
            1012 => Some(Self::Revoked),
            _ => None,
        }
    }

    pub fn code_i64(self) -> i64 {
        self as i64
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::NotFound => "NotFound",
            Self::AlreadyExists => "AlreadyExists",
            Self::PermissionDenied => "PermissionDenied",
            Self::ReadOnly => "ReadOnly",
            Self::UnsupportedSpecVersion => "UnsupportedSpecVersion",
            Self::InvalidSubmission => "InvalidSubmission",
            Self::PreconditionFailed => "PreconditionFailed",
            Self::InvalidStoredData => "InvalidStoredData",
            Self::Unavailable => "Unavailable",
            Self::Unauthenticated => "Unauthenticated",
            Self::Deleted => "Deleted",
            Self::Revoked => "Revoked",
        }
    }

    /// Lowercase hyphenated message as used by OpenRPC method error listings & wire responses.
    pub fn wire_message(self) -> &'static str {
        match self {
            Self::NotFound => "not-found",
            Self::AlreadyExists => "already-exists",
            Self::PermissionDenied => "permission-denied",
            Self::ReadOnly => "read-only",
            Self::UnsupportedSpecVersion => "unsupported-spec-version",
            Self::InvalidSubmission => "invalid-submission",
            Self::PreconditionFailed => "precondition-failed",
            Self::InvalidStoredData => "invalid-stored-data",
            Self::Unavailable => "unavailable",
            Self::Unauthenticated => "unauthenticated",
            Self::Deleted => "deleted",
            Self::Revoked => "revoked",
        }
    }

    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Unavailable)
    }

    pub fn is_search_failure(self) -> bool {
        matches!(
            self,
            Self::NotFound | Self::PermissionDenied | Self::InvalidStoredData | Self::Unavailable
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Store,
    Craft,
    Revision,
    File,
    CraftIndex,
    CraftManifest,
    CraftMetadata,
}

impl ResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Craft => "craft",
            Self::Revision => "revision",
            Self::File => "file",
            Self::CraftIndex => "craft_index",
            Self::CraftManifest => "craft_manifest",
            Self::CraftMetadata => "craft_metadata",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorReason {
    NamedParametersRequired,
    Required,
    UnknownParameter,
    NullNotAllowed,
    ExpectedString,
    ExpectedInteger,
    ExpectedBoolean,
    ExpectedArray,
    ExpectedObject,
    InvalidChoice,
    OutOfRange,
    RequestTooLarge,
    InvalidValue,
    InvalidDigest,
    InvalidUserUri,
    InvalidCraftUri,
    InvalidStoreUri,
    BackendScopeMismatch,
    DefaultRevisionDeletion,
    CraftUriRevisionRequired,
    RevisionNotAllowed,
    SourceRevisionRequired,
    SourceIdentityMismatch,
    SourceStoreMismatch,
    DuplicateStoreUris,
    InvalidPath,
    InvalidFilePaths,
    NotInRevision,
    ResponseFormUnavailable,
    ContentEncodingRequired,
    InvalidBase64,
    InvalidTextEncoding,
    InvalidQuery,
    QueryCasefoldTooLong,
    InvalidCursor,
    CursorExpired,
    AuthenticationChanged,
    InvalidData,
    UnsupportedSpecVersion,
    InvalidDocument,
    MissingFile,
    ManifestDigestMismatch,
    MembershipMismatch,
    FileMismatch,
    LocalData,
    AudienceMismatch,
}

impl ErrorReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NamedParametersRequired => "named_parameters_required",
            Self::Required => "required",
            Self::UnknownParameter => "unknown_parameter",
            Self::NullNotAllowed => "null_not_allowed",
            Self::ExpectedString => "expected_string",
            Self::ExpectedInteger => "expected_integer",
            Self::ExpectedBoolean => "expected_boolean",
            Self::ExpectedArray => "expected_array",
            Self::ExpectedObject => "expected_object",
            Self::InvalidChoice => "invalid_choice",
            Self::OutOfRange => "out_of_range",
            Self::RequestTooLarge => "request_too_large",
            Self::InvalidValue => "invalid_value",
            Self::InvalidDigest => "invalid_digest",
            Self::InvalidUserUri => "invalid_user_uri",
            Self::InvalidCraftUri => "invalid_craft_uri",
            Self::InvalidStoreUri => "invalid_store_uri",
            Self::BackendScopeMismatch => "backend_scope_mismatch",
            Self::DefaultRevisionDeletion => "default_revision_deletion",
            Self::CraftUriRevisionRequired => "craft_uri_revision_required",
            Self::RevisionNotAllowed => "revision_not_allowed",
            Self::SourceRevisionRequired => "source_revision_required",
            Self::SourceIdentityMismatch => "source_identity_mismatch",
            Self::SourceStoreMismatch => "source_store_mismatch",
            Self::DuplicateStoreUris => "duplicate_store_uris",
            Self::InvalidPath => "invalid_path",
            Self::InvalidFilePaths => "invalid_file_paths",
            Self::NotInRevision => "not_in_revision",
            Self::ResponseFormUnavailable => "response_form_unavailable",
            Self::ContentEncodingRequired => "content_encoding_required",
            Self::InvalidBase64 => "invalid_base64",
            Self::InvalidTextEncoding => "invalid_text_encoding",
            Self::InvalidQuery => "invalid_query",
            Self::QueryCasefoldTooLong => "query_casefold_too_long",
            Self::InvalidCursor => "invalid_cursor",
            Self::CursorExpired => "cursor_expired",
            Self::AuthenticationChanged => "authentication_changed",
            Self::InvalidData => "invalid_data",
            Self::UnsupportedSpecVersion => "unsupported_spec_version",
            Self::InvalidDocument => "invalid_document",
            Self::MissingFile => "missing_file",
            Self::ManifestDigestMismatch => "manifest_digest_mismatch",
            Self::MembershipMismatch => "membership_mismatch",
            Self::FileMismatch => "file_mismatch",
            Self::LocalData => "local_data",
            Self::AudienceMismatch => "audience_mismatch",
        }
    }

    pub fn valid_for_csp(self, code: CspErrorCode) -> bool {
        match code {
            CspErrorCode::InvalidSubmission => matches!(
                self,
                Self::InvalidData
                    | Self::UnsupportedSpecVersion
                    | Self::InvalidDocument
                    | Self::MissingFile
                    | Self::ManifestDigestMismatch
                    | Self::MembershipMismatch
                    | Self::FileMismatch
                    | Self::LocalData
                    | Self::AudienceMismatch
            ),
            CspErrorCode::InvalidStoredData => matches!(
                self,
                Self::InvalidData
                    | Self::InvalidDocument
                    | Self::MissingFile
                    | Self::ManifestDigestMismatch
                    | Self::MembershipMismatch
                    | Self::FileMismatch
            ),
            CspErrorCode::Unavailable | CspErrorCode::Unauthenticated => {
                matches!(self, Self::AuthenticationChanged)
            }
            _ => false,
        }
    }

    pub fn valid_for_invalid_params(self) -> bool {
        matches!(
            self,
            Self::NamedParametersRequired
                | Self::Required
                | Self::UnknownParameter
                | Self::NullNotAllowed
                | Self::ExpectedString
                | Self::ExpectedInteger
                | Self::ExpectedBoolean
                | Self::ExpectedArray
                | Self::ExpectedObject
                | Self::InvalidChoice
                | Self::OutOfRange
                | Self::RequestTooLarge
                | Self::InvalidValue
                | Self::InvalidDigest
                | Self::InvalidUserUri
                | Self::InvalidCraftUri
                | Self::InvalidStoreUri
                | Self::BackendScopeMismatch
                | Self::DefaultRevisionDeletion
                | Self::CraftUriRevisionRequired
                | Self::RevisionNotAllowed
                | Self::SourceRevisionRequired
                | Self::SourceIdentityMismatch
                | Self::SourceStoreMismatch
                | Self::DuplicateStoreUris
                | Self::InvalidPath
                | Self::InvalidFilePaths
                | Self::NotInRevision
                | Self::ResponseFormUnavailable
                | Self::ContentEncodingRequired
                | Self::InvalidBase64
                | Self::InvalidTextEncoding
                | Self::InvalidQuery
                | Self::QueryCasefoldTooLong
                | Self::InvalidCursor
                | Self::CursorExpired
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorResource {
    pub kind: ResourceKind,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMetadataValue {
    Int(i64),
    Bool(bool),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendErrorDetail {
    pub namespace: String,
    pub reason: String,
    pub metadata: BTreeMap<String, BackendMetadataValue>,
}

impl BackendErrorDetail {
    pub fn atproto(reason: impl Into<String>) -> Self {
        Self {
            namespace: ATPROTO_ERROR_NAMESPACE.to_string(),
            reason: reason.into(),
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: BackendMetadataValue) -> Self {
        if self.metadata.len() < 8 {
            self.metadata.insert(key.into(), value);
        }
        self
    }

    fn to_json(&self) -> Option<Value> {
        if !valid_backend_namespace(&self.namespace) || !valid_reason_token(&self.reason) {
            return None;
        }
        let mut obj = Map::new();
        obj.insert("namespace".into(), Value::String(self.namespace.clone()));
        obj.insert("reason".into(), Value::String(self.reason.clone()));
        if !self.metadata.is_empty() {
            let mut meta = Map::new();
            for (k, v) in self.metadata.iter().take(8) {
                if !valid_meta_key(k) {
                    continue;
                }
                let val = match v {
                    BackendMetadataValue::Int(i) => Value::Number((*i).into()),
                    BackendMetadataValue::Bool(b) => Value::Bool(*b),
                    BackendMetadataValue::String(s) => {
                        if !valid_meta_string(s) {
                            continue;
                        }
                        Value::String(s.clone())
                    }
                };
                meta.insert(k.clone(), val);
            }
            if !meta.is_empty() {
                obj.insert("metadata".into(), Value::Object(meta));
            }
        }
        Some(Value::Object(obj))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorDetails {
    pub reason: Option<ErrorReason>,
    pub resource: Option<ErrorResource>,
    pub parameter: Option<String>,
    pub retry_after: Option<u32>,
    pub default_revision_digest: Option<String>,
    pub diagnostic_id: Option<String>,
    pub backend: Option<BackendErrorDetail>,
}

impl ErrorDetails {
    pub fn with_reason(mut self, reason: ErrorReason) -> Self {
        self.reason = Some(reason);
        self
    }

    pub fn with_resource(mut self, kind: ResourceKind, path: Option<String>) -> Self {
        self.resource = Some(ErrorResource { kind, path });
        self
    }

    pub fn with_parameter(mut self, parameter: impl Into<String>) -> Self {
        self.parameter = Some(parameter.into());
        self
    }

    pub fn with_retry_after(mut self, seconds: u32) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    pub fn with_default_revision_digest(mut self, digest: impl Into<String>) -> Self {
        self.default_revision_digest = Some(digest.into());
        self
    }

    pub fn with_diagnostic_id(mut self, diagnostic_id: impl Into<String>) -> Self {
        self.diagnostic_id = Some(diagnostic_id.into());
        self
    }

    pub fn with_backend(mut self, backend: BackendErrorDetail) -> Self {
        self.backend = Some(backend);
        self
    }

    /// Project details for wire encoding while enforcing CSP restricted-field & boundedness rules.
    pub fn to_wire_map(&self, code: i64) -> Option<Map<String, Value>> {
        let mut obj = Map::new();
        let csp = CspErrorCode::from_i64(code);

        if let Some(reason) = self.reason {
            let allowed = if code == JSONRPC_INVALID_PARAMS {
                reason.valid_for_invalid_params()
            } else if let Some(csp_code) = csp {
                reason.valid_for_csp(csp_code)
            } else {
                false
            };
            if allowed {
                obj.insert("reason".into(), Value::String(reason.as_str().to_string()));
            }
        }

        if let Some(resource) = &self.resource {
            let mut r = Map::new();
            r.insert("kind".into(), Value::String(resource.kind.as_str().to_string()));
            if let Some(path) = &resource.path
                && valid_error_path(path)
            {
                r.insert("path".into(), Value::String(path.clone()));
            }
            obj.insert("resource".into(), Value::Object(r));
        }

        if matches!(code, JSONRPC_INVALID_PARAMS)
            || matches!(csp, Some(CspErrorCode::PreconditionFailed))
        {
            if let Some(param) = &self.parameter
                && valid_parameter_pointer(param)
            {
                obj.insert("parameter".into(), Value::String(param.clone()));
            }
        }

        if matches!(csp, Some(CspErrorCode::Unavailable))
            && let Some(retry) = self.retry_after
            && (1..=86_400).contains(&retry)
        {
            obj.insert("retry_after".into(), Value::Number(retry.into()));
        }

        if matches!(csp, Some(CspErrorCode::Revoked))
            && let Some(digest) = &self.default_revision_digest
            && crate::csp::uri::check_digest(digest).is_ok()
        {
            obj.insert("default_revision_digest".into(), Value::String(digest.clone()));
        }

        if let Some(diag) = &self.diagnostic_id
            && valid_diagnostic_id(diag)
        {
            obj.insert("diagnostic_id".into(), Value::String(diag.clone()));
        }

        if let Some(backend) = &self.backend
            && let Some(val) = backend.to_json()
        {
            obj.insert("backend".into(), val);
        }

        if obj.is_empty() { None } else { Some(obj) }
    }
}

#[derive(Debug, Clone)]
pub enum RpcError {
    /// Standard JSON-RPC transport/parameter error (-32700..-32603).
    JsonRpc {
        code: i64,
        message: String,
        details: ErrorDetails,
    },
    /// CSP application error (1001..1012). `internal_log` is NEVER sent over the wire.
    Csp {
        code: CspErrorCode,
        details: ErrorDetails,
        internal_log: Option<String>,
    },
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonRpc { code, message, .. } => write!(f, "JSON-RPC {code}: {message}"),
            Self::Csp {
                code,
                internal_log,
                ..
            } => {
                if let Some(log) = internal_log {
                    write!(f, "CSP {} ({}): {log}", code.code_i64(), code.name())
                } else {
                    write!(f, "CSP {} ({})", code.code_i64(), code.name())
                }
            }
        }
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    pub fn invalid_params(reason: ErrorReason, parameter: Option<&str>) -> Self {
        let mut details = ErrorDetails::default().with_reason(reason);
        if let Some(p) = parameter {
            details = details.with_parameter(p);
        }
        Self::JsonRpc {
            code: JSONRPC_INVALID_PARAMS,
            message: "Invalid params".to_string(),
            details,
        }
    }

    pub fn invalid_params_with_resource(
        reason: ErrorReason,
        kind: ResourceKind,
        parameter: Option<&str>,
    ) -> Self {
        let mut details = ErrorDetails::default()
            .with_reason(reason)
            .with_resource(kind, None);
        if let Some(p) = parameter {
            details = details.with_parameter(p);
        }
        Self::JsonRpc {
            code: JSONRPC_INVALID_PARAMS,
            message: "Invalid params".to_string(),
            details,
        }
    }

    pub fn internal_with_log(log: impl Into<String>) -> Self {
        let diag = new_diagnostic_id();
        let msg = log.into();
        eprintln!("[csp-backend] internal error diagnostic_id={diag}: {msg}");
        Self::JsonRpc {
            code: JSONRPC_INTERNAL_ERROR,
            message: "Internal error".to_string(),
            details: ErrorDetails::default().with_diagnostic_id(diag),
        }
    }

    pub fn not_found(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::NotFound,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn already_exists(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::AlreadyExists,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn permission_denied(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::PermissionDenied,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn read_only(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::ReadOnly,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn unsupported_spec(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::UnsupportedSpecVersion,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn invalid_submission(
        reason: ErrorReason,
        kind: ResourceKind,
        path: Option<String>,
        log: impl Into<String>,
    ) -> Self {
        Self::Csp {
            code: CspErrorCode::InvalidSubmission,
            details: ErrorDetails::default()
                .with_reason(reason)
                .with_resource(kind, path),
            internal_log: Some(log.into()),
        }
    }

    pub fn precondition_failed(kind: ResourceKind, parameter: Option<&str>) -> Self {
        let mut details = ErrorDetails::default().with_resource(kind, None);
        if let Some(p) = parameter {
            details = details.with_parameter(p);
        }
        Self::Csp {
            code: CspErrorCode::PreconditionFailed,
            details,
            internal_log: None,
        }
    }

    pub fn invalid_stored_data(
        reason: ErrorReason,
        kind: ResourceKind,
        path: Option<String>,
        log: impl Into<String>,
    ) -> Self {
        Self::Csp {
            code: CspErrorCode::InvalidStoredData,
            details: ErrorDetails::default()
                .with_reason(reason)
                .with_resource(kind, path),
            internal_log: Some(log.into()),
        }
    }

    pub fn unavailable(reason: Option<ErrorReason>, retry_after: Option<u32>, log: impl Into<String>) -> Self {
        let mut details = ErrorDetails::default();
        if let Some(r) = reason {
            details = details.with_reason(r);
        }
        if let Some(sec) = retry_after {
            details = details.with_retry_after(sec);
        }
        Self::Csp {
            code: CspErrorCode::Unavailable,
            details,
            internal_log: Some(log.into()),
        }
    }

    pub fn unauthenticated(reason: Option<ErrorReason>) -> Self {
        let mut details = ErrorDetails::default();
        if let Some(r) = reason {
            details = details.with_reason(r);
        }
        Self::Csp {
            code: CspErrorCode::Unauthenticated,
            details,
            internal_log: None,
        }
    }

    pub fn unauthenticated_with_log(log: impl Into<String>) -> Self {
        Self::Csp {
            code: CspErrorCode::Unauthenticated,
            details: ErrorDetails::default(),
            internal_log: Some(log.into()),
        }
    }

    pub fn deleted(kind: ResourceKind) -> Self {
        Self::Csp {
            code: CspErrorCode::Deleted,
            details: ErrorDetails::default().with_resource(kind, None),
            internal_log: None,
        }
    }

    pub fn revoked(default_revision_digest: impl Into<String>) -> Self {
        Self::Csp {
            code: CspErrorCode::Revoked,
            details: ErrorDetails::default()
                .with_resource(ResourceKind::Revision, None)
                .with_default_revision_digest(default_revision_digest),
            internal_log: None,
        }
    }

    pub fn with_backend(mut self, backend: BackendErrorDetail) -> Self {
        match &mut self {
            Self::JsonRpc { details, .. } | Self::Csp { details, .. } => {
                details.backend = Some(backend);
            }
        }
        self
    }

    pub fn with_parameter(mut self, parameter: impl Into<String>) -> Self {
        match &mut self {
            Self::JsonRpc { details, .. } | Self::Csp { details, .. } => {
                details.parameter = Some(parameter.into());
            }
        }
        self
    }

    /// Filter error against the OpenRPC method's allowed error contract.
    /// Any disallowed CSP error is logged privately and downgraded to -32603 with diagnostic_id.
    pub fn sanitize_for_method(self, method: &str) -> Self {
        match &self {
            Self::JsonRpc { .. } => self,
            Self::Csp {
                code, internal_log, ..
            } => {
                let allowed = method_allowed_errors(method);
                if allowed.contains(code) {
                    self
                } else {
                    let diag = new_diagnostic_id();
                    eprintln!(
                        "[csp-backend] disallowed error {} for method {method} diagnostic_id={diag}: {}",
                        code.name(),
                        internal_log.as_deref().unwrap_or("")
                    );
                    Self::JsonRpc {
                        code: JSONRPC_INTERNAL_ERROR,
                        message: "Internal error".to_string(),
                        details: ErrorDetails::default().with_diagnostic_id(diag),
                    }
                }
            }
        }
    }

    /// Serialize `{code, message, data?}` object (for JSON-RPC error envelopes and search failures).
    pub fn to_error_object(&self) -> Value {
        let (code, message, details) = match self {
            Self::JsonRpc {
                code,
                message,
                details,
            } => (*code, message.as_str(), details),
            Self::Csp { code, details, .. } => (code.code_i64(), code.wire_message(), details),
        };
        let mut obj = Map::new();
        obj.insert("code".into(), Value::Number(code.into()));
        obj.insert("message".into(), Value::String(message.to_string()));
        if let Some(data) = details.to_wire_map(code) {
            obj.insert("data".into(), Value::Object(data));
        }
        Value::Object(obj)
    }

    pub fn to_jsonrpc_response(&self, id: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": self.to_error_object(),
        })
    }
}

pub fn method_allowed_errors(method: &str) -> BTreeSet<CspErrorCode> {
    use CspErrorCode::*;
    let slice: &[CspErrorCode] = match method {
        "rpc.discover" => &[],
        "auth/whoami" => &[Unavailable, Unauthenticated],
        "stores/resolve" => &[
            NotFound,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
        ],
        "stores/search" => &[PermissionDenied, Unavailable, Unauthenticated],
        "crafts/search" => &[
            PermissionDenied,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
        ],
        "crafts/list" => &[
            NotFound,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
        ],
        "crafts/fetch" => &[
            NotFound,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
            Deleted,
            Revoked,
        ],
        "crafts/assets/fetch" => &[
            NotFound,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
            Deleted,
        ],
        "crafts/publish" => &[
            NotFound,
            AlreadyExists,
            PermissionDenied,
            ReadOnly,
            UnsupportedSpecVersion,
            InvalidSubmission,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
            Deleted,
        ],
        "crafts/update" => &[
            NotFound,
            AlreadyExists,
            PermissionDenied,
            ReadOnly,
            UnsupportedSpecVersion,
            InvalidSubmission,
            PreconditionFailed,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
            Deleted,
        ],
        "crafts/deprecate"
        | "crafts/undeprecate"
        | "crafts/revisions/revoke"
        | "crafts/revisions/unrevoke"
        | "crafts/delete"
        | "crafts/revisions/delete" => &[
            NotFound,
            PermissionDenied,
            ReadOnly,
            UnsupportedSpecVersion,
            PreconditionFailed,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
            Deleted,
        ],
        "stores/create" => &[
            AlreadyExists,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidSubmission,
            Unavailable,
            Unauthenticated,
        ],
        "stores/update" => &[
            NotFound,
            PermissionDenied,
            UnsupportedSpecVersion,
            InvalidSubmission,
            PreconditionFailed,
            InvalidStoredData,
            Unavailable,
            Unauthenticated,
        ],
        _ => &[],
    };
    slice.iter().copied().collect()
}

pub fn new_diagnostic_id() -> String {
    hex::encode(uuid::Uuid::new_v4().as_bytes())
}

fn valid_parameter_pointer(s: &str) -> bool {
    if !s.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = s[1..].split('/').collect();
    if parts.is_empty() || parts.len() > 8 {
        return false;
    }
    if !(1..=64).contains(&parts[0].len())
        || !parts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    for seg in &parts[1..] {
        let is_ident = (1..=64).contains(&seg.len())
            && (seg.as_bytes()[0].is_ascii_alphabetic() || seg.as_bytes()[0] == b'_')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let is_index = *seg == "0"
            || (!seg.is_empty()
                && seg.len() <= 16
                && seg.as_bytes()[0].is_ascii_digit()
                && seg.as_bytes()[0] != b'0'
                && seg.bytes().all(|b| b.is_ascii_digit()));
        if !is_ident && !is_index {
            return false;
        }
    }
    true
}

fn valid_error_path(s: &str) -> bool {
    let count = s.chars().count();
    (1..=1024).contains(&count) && s.chars().all(|c| !('\u{0000}'..='\u{001f}').contains(&c) && c != '\u{007f}')
}

fn valid_diagnostic_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_backend_namespace(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_reason_token(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_meta_key(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_meta_string(s: &str) -> bool {
    s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'@' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_contract_filters_restricted_fields() {
        let err = RpcError::Csp {
            code: CspErrorCode::NotFound,
            details: ErrorDetails::default()
                .with_resource(ResourceKind::Store, None)
                .with_parameter("/store_uri")
                .with_retry_after(5)
                .with_default_revision_digest(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
            internal_log: Some("secret upstream url https://internal".into()),
        };
        let wire = err.to_error_object();
        let data = wire.get("data").unwrap().as_object().unwrap();
        assert!(!data.contains_key("parameter"));
        assert!(!data.contains_key("retry_after"));
        assert!(!data.contains_key("default_revision_digest"));
        assert_eq!(data["resource"]["kind"], "store");
        assert!(!wire.to_string().contains("secret"));
    }

    #[test]
    fn revoked_keeps_default_revision_digest_and_disallowed_error_downgrades() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = RpcError::revoked(digest).sanitize_for_method("crafts/fetch");
        let wire = err.to_error_object();
        assert_eq!(wire["code"], 1012);
        assert_eq!(wire["data"]["default_revision_digest"], digest);

        // Revoked is NOT allowed on crafts/list -> must downgrade to -32603
        let bad = RpcError::revoked(digest).sanitize_for_method("crafts/list");
        let bad_wire = bad.to_error_object();
        assert_eq!(bad_wire["code"], -32603);
        assert!(bad_wire["data"]["diagnostic_id"].as_str().unwrap().len() == 32);
    }
}
