use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::csp::canonical::parse_strict_json_value;
use crate::csp::errors::{
    ErrorDetails, ErrorReason, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR, RpcError,
};
use crate::csp::rpc::RpcDispatcher;

fn rpc_error_envelope(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = Map::new();
    err.insert("code".into(), Value::Number(code.into()));
    err.insert("message".into(), Value::String(message.to_string()));
    if let Some(d) = data {
        err.insert("data".into(), d);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(err),
    })
}

/// Read up to `limit` bytes stopping right after the first `b'\n'`.
/// Returns `(bytes, hit_eof)`.
async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut limited = reader.take(limit as u64);
    let n = limited.read_until(b'\n', &mut buf).await?;
    Ok((buf, n == 0))
}

/// Serve CSP JSON-RPC 2.0 over stdin/stdout with stdout reserved exclusively for protocol lines.
pub async fn serve_stdio(dispatcher: &RpcDispatcher) -> Result<(), String> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut writer = stdout;
    serve_async_streams(dispatcher, &mut reader, &mut writer).await
}

/// Serve newline-delimited UTF-8 JSON-RPC 2.0 frames on arbitrary async streams.
/// Enforces `max_message_bytes`: stops at `max_message_bytes + 1`, writes `-32700` `"Invalid frame"`
/// and closes on oversized or unterminated frames without draining unbounded input.
pub async fn serve_async_streams<R, W>(
    dispatcher: &RpcDispatcher,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_bytes = dispatcher.config().max_message_bytes;
    loop {
        let (frame, eof) = read_line_bounded(reader, max_bytes + 1)
            .await
            .map_err(|e| format!("stdio read error: {e}"))?;
        if eof && frame.is_empty() {
            return Ok(());
        }
        if frame.len() > max_bytes || !frame.ends_with(b"\n") {
            let err_frame = rpc_error_envelope(Value::Null, JSONRPC_PARSE_ERROR, "Invalid frame", None);
            let mut out = serde_json::to_vec(&err_frame).map_err(|e| e.to_string())?;
            out.push(b'\n');
            if out.len() <= max_bytes {
                writer
                    .write_all(&out)
                    .await
                    .map_err(|e| format!("stdio write error: {e}"))?;
                writer
                    .flush()
                    .await
                    .map_err(|e| format!("stdio flush error: {e}"))?;
            }
            return Ok(());
        }

        if let Some(response_val) = dispatch_line(dispatcher, &frame).await {
            let encoded = encode_bounded_response(response_val, max_bytes);
            if let Some(mut line) = encoded {
                line.push(b'\n');
                writer
                    .write_all(&line)
                    .await
                    .map_err(|e| format!("stdio write error: {e}"))?;
                writer
                    .flush()
                    .await
                    .map_err(|e| format!("stdio flush error: {e}"))?;
            } else {
                // Even the transport-limit error envelope exceeded `max_message_bytes`; close cleanly.
                return Ok(());
            }
        }
    }
}

fn encode_bounded_response(response: Value, max_bytes: usize) -> Option<Vec<u8>> {
    let encoded = serde_json::to_vec(&response).ok()?;
    if encoded.len() + 1 <= max_bytes {
        return Some(encoded);
    }
    let fallback = match response {
        Value::Array(replies) => Value::Array(
            replies
                .into_iter()
                .map(|r| {
                    let id = r.get("id").cloned().unwrap_or(Value::Null);
                    rpc_error_envelope(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "Response exceeds transport limit",
                        None,
                    )
                })
                .collect(),
        ),
        single => {
            let id = single.get("id").cloned().unwrap_or(Value::Null);
            rpc_error_envelope(
                id,
                JSONRPC_INTERNAL_ERROR,
                "Response exceeds transport limit",
                None,
            )
        }
    };
    let err_encoded = serde_json::to_vec(&fallback).ok()?;
    if err_encoded.len() + 1 <= max_bytes {
        Some(err_encoded)
    } else {
        None
    }
}

/// Dispatch one complete bounded line (trailing `\n` optional).
pub async fn dispatch_line(dispatcher: &RpcDispatcher, raw: &[u8]) -> Option<Value> {
    let max_bytes = dispatcher.config().max_message_bytes;
    if raw.len() > max_bytes || raw.starts_with(b"\xef\xbb\xbf") {
        return Some(rpc_error_envelope(
            Value::Null,
            JSONRPC_PARSE_ERROR,
            "Parse error",
            None,
        ));
    }
    let doc = match parse_strict_json_value(raw, max_bytes) {
        Ok(v) => v,
        Err(_) => {
            return Some(rpc_error_envelope(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "Parse error",
                None,
            ));
        }
    };
    dispatch_parsed_document(dispatcher, doc).await
}

/// Dispatch a complete message frame where an oversized message can still be classified
/// according to CSP §2.2 (batch -> -32600 null id; single request with id -> -32602 request_too_large;
/// single notification -> dropped).
pub async fn dispatch_complete_message(dispatcher: &RpcDispatcher, raw: &[u8]) -> Option<Value> {
    let max_bytes = dispatcher.config().max_message_bytes;
    if raw.len() > max_bytes {
        let trimmed = raw
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .collect::<Vec<_>>();
        if trimmed.starts_with(b"[") {
            return Some(rpc_error_envelope(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request",
                None,
            ));
        }
        if let Ok(Value::Object(obj)) = parse_strict_json_value(raw, usize::MAX) {
            if let Some(id) = obj.get("id")
                && valid_id_value(id)
            {
                let details = ErrorDetails::default()
                    .with_reason(ErrorReason::RequestTooLarge)
                    .to_wire_map(crate::csp::errors::JSONRPC_INVALID_PARAMS)
                    .map(Value::Object);
                return Some(rpc_error_envelope(
                    id.clone(),
                    crate::csp::errors::JSONRPC_INVALID_PARAMS,
                    "Invalid params",
                    details,
                ));
            }
            return None;
        }
        return Some(rpc_error_envelope(
            Value::Null,
            JSONRPC_PARSE_ERROR,
            "Parse error",
            None,
        ));
    }
    dispatch_line(dispatcher, raw).await
}

async fn dispatch_parsed_document(dispatcher: &RpcDispatcher, doc: Value) -> Option<Value> {
    let max_batch = dispatcher.config().max_batch_items;
    match doc {
        Value::Array(items) => {
            if items.is_empty() || items.len() > max_batch {
                return Some(rpc_error_envelope(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request",
                    None,
                ));
            }
            let mut replies = Vec::with_capacity(items.len());
            for item in items {
                if let Some(reply) = dispatch_single(dispatcher, item).await {
                    replies.push(reply);
                }
            }
            if replies.is_empty() {
                None
            } else {
                Some(Value::Array(replies))
            }
        }
        other => dispatch_single(dispatcher, other).await,
    }
}

fn valid_id_value(v: &Value) -> bool {
    match v {
        Value::Null | Value::String(_) => true,
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        _ => false,
    }
}

fn check_envelope(obj: &Map<String, Value>) -> Result<(), ()> {
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(());
    }
    if obj.get("method").and_then(Value::as_str).is_none() {
        return Err(());
    }
    if let Some(id) = obj.get("id")
        && !valid_id_value(id)
    {
        return Err(());
    }
    if let Some(params) = obj.get("params")
        && !matches!(params, Value::Object(_) | Value::Array(_))
    {
        return Err(());
    }
    Ok(())
}

async fn dispatch_single(dispatcher: &RpcDispatcher, doc: Value) -> Option<Value> {
    let Some(obj) = doc.as_object() else {
        return Some(rpc_error_envelope(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
            None,
        ));
    };
    if check_envelope(obj).is_err() {
        return Some(rpc_error_envelope(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
            None,
        ));
    }

    let is_notification = !obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let default_params = Value::Object(Map::new());
    let params = obj.get("params").unwrap_or(&default_params);

    if !params.is_object() {
        if is_notification {
            return None;
        }
        let err = RpcError::invalid_params(ErrorReason::NamedParametersRequired, None);
        return Some(err.to_jsonrpc_response(id));
    }

    let outcome = dispatcher.call(method, params).await;
    if is_notification {
        return None;
    }
    match outcome {
        Ok(result) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
        Err(err) => Some(err.to_jsonrpc_response(id)),
    }
}
