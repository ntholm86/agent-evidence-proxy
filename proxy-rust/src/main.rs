mod jcs;
mod ledger;
mod ulid;

use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::{OriginalUri, Path as PathParam, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::post,
    Json, Router,
};
use bytes::Bytes;
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    sync::Arc,
};
use tracing::{error, info};

const SESSION_HEADER: &str = "x-aep-session";
/// Prefix of the proxy's own headers; they are never forwarded upstream.
const OWN_PREFIX: &str = "x-aep-";
/// Names from before the rename to AEP. They fail loudly instead of being ignored.
const RETIRED_PREFIX: &str = "x-harness-";
const RETIRED_ENV: [(&str, &str); 3] = [
    ("HARNESS_ROOT", "AEP_ROOT"),
    ("HARNESS_LISTEN", "AEP_LISTEN"),
    ("HARNESS_DEFAULT_SESSION", "AEP_DEFAULT_SESSION"),
];
const STREAM_REFUSED: &str =
    "streaming is not supported: a response cannot be captured before it is released";

/// Error answer: status plus a JSON body `{"error": {"message": ...}}`.
type Reject = (StatusCode, Json<Value>);

fn reject(status: StatusCode, message: &str) -> Reject {
    (status, Json(json!({"error": {"message": message}})))
}

type Extracted = (String, Option<Value>, Option<Value>);

/// Refuse to start when a variable from before the rename is set, naming its new name.
fn check_retired_env(is_set: impl Fn(&str) -> bool) -> Result<()> {
    for (old, new) in RETIRED_ENV {
        if is_set(old) {
            anyhow::bail!("{old} is no longer read; set {new} instead");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureProfile {
    MetadataOnly,
    PointerHash,
    Redacted,
    RawOptIn,
}

impl CaptureProfile {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "metadata-only" => Ok(Self::MetadataOnly),
            "pointer/hash" => Ok(Self::PointerHash),
            "redacted" => Ok(Self::Redacted),
            "raw-opt-in" => Ok(Self::RawOptIn),
            other => anyhow::bail!(
                "AEP_CAPTURE_PROFILE must be metadata-only, pointer/hash, redacted or raw-opt-in (got {other:?})"
            ),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MetadataOnly => "metadata-only",
            Self::PointerHash => "pointer/hash",
            Self::Redacted => "redacted",
            Self::RawOptIn => "raw-opt-in",
        }
    }
}

#[derive(Clone, Debug)]
struct CapturePolicy {
    profile: CaptureProfile,
    revision: String,
    retention_class: String,
    scope: String,
    redacted_fields: Vec<String>,
    protected_payload_root: Option<PathBuf>,
}

impl CapturePolicy {
    fn from_env() -> Result<Self> {
        let required = |name: &str| -> Result<String> {
            match std::env::var(name) {
                Ok(value) if !value.trim().is_empty() => Ok(value),
                _ => anyhow::bail!("{name} must be set before AEP starts"),
            }
        };
        let profile = CaptureProfile::parse(&required("AEP_CAPTURE_PROFILE")?)?;
        let redacted_fields = if profile == CaptureProfile::Redacted {
            parse_redacted_fields(&required("AEP_REDACT_FIELDS")?)?
        } else {
            Vec::new()
        };
        let protected_payload_root = if profile == CaptureProfile::PointerHash {
            Some(PathBuf::from(required("AEP_PROTECTED_PAYLOAD_ROOT")?))
        } else {
            None
        };
        Ok(Self {
            profile,
            revision: required("AEP_PRIVACY_POLICY_REVISION")?,
            retention_class: required("AEP_RETENTION_CLASS")?,
            scope: required("AEP_CAPTURE_SCOPE")?,
            redacted_fields,
            protected_payload_root,
        })
    }

    fn store_protected_payload(&self, payload: &[u8]) -> Result<ProtectedPayload> {
        let root = self
            .protected_payload_root
            .as_ref()
            .context("pointer/hash profile requires AEP_PROTECTED_PAYLOAD_ROOT")?;
        std::fs::create_dir_all(root).context("failed to create protected payload directory")?;
        let digest = ledger::hash_bytes(payload);
        let key = digest.strip_prefix("sha256:").unwrap();
        let object_id = format!("{}-{key}", ulid::new_ulid());
        let path = root.join(format!("{object_id}.payload"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .context("failed to create protected payload")?;
        file.write_all(payload)
            .context("failed to write protected payload")?;
        file.sync_all()
            .context("failed to fsync protected payload")?;
        Ok(ProtectedPayload {
            reference: json!({
                "uri": format!("aep-protected://{object_id}"),
                "sha256": digest,
                "bytes": payload.len(),
            }),
            path,
            created: true,
        })
    }

    fn apply(
        &self,
        reason: &str,
        think: Option<&Value>,
        act: Option<&Value>,
        usage: Option<Value>,
    ) -> (String, Option<Value>, Option<Value>, Option<Value>, Value) {
        let observed = json!({
            "reason": !reason.is_empty(),
            "think": think.is_some(),
            "act": act.is_some(),
            "usage": usage.is_some(),
        });
        let observed_payload_bytes = payload_bytes(reason, think, act, usage.as_ref());
        let omitted = match self.profile {
            CaptureProfile::MetadataOnly | CaptureProfile::PointerHash => {
                let mut fields = Vec::new();
                if !reason.is_empty() {
                    fields.push("reason");
                }
                if think.is_some() {
                    fields.push("think");
                }
                if act.is_some() {
                    fields.push("act");
                }
                fields
            }
            CaptureProfile::Redacted | CaptureProfile::RawOptIn => Vec::new(),
        };
        let mut capture = json!({
            "profile": self.profile.name(),
            "policy_revision": self.revision,
            "retention_class": self.retention_class,
            "scope": self.scope,
            "observed": observed,
            "omitted": omitted,
        });
        let (retained_reason, retained_think, retained_act, retained_usage, mut capture) =
            match self.profile {
                CaptureProfile::MetadataOnly | CaptureProfile::PointerHash => {
                    let mut digests = serde_json::Map::new();
                    if !reason.is_empty() {
                        digests.insert(
                            "reason".to_string(),
                            json!(ledger::hash_value(&json!(reason))),
                        );
                    }
                    if let Some(value) = think {
                        digests.insert("think".to_string(), json!(ledger::hash_value(value)));
                    }
                    if let Some(value) = act {
                        digests.insert("act".to_string(), json!(ledger::hash_value(value)));
                    }
                    if let Some(raw_usage) = usage.as_ref().and_then(|u| u.get("raw")) {
                        digests.insert(
                            "usage_raw".to_string(),
                            json!(ledger::hash_value(raw_usage)),
                        );
                        if let Some(arr) = capture["omitted"].as_array_mut() {
                            if !arr.iter().any(|v| v.as_str() == Some("usage_raw")) {
                                arr.push(json!("usage_raw"));
                            }
                        }
                    }
                    capture["content_digests"] = Value::Object(digests);
                    let usage = usage.and_then(|value| {
                        let mut object = serde_json::Map::new();
                        if let Some(input) = value.get("input_tokens") {
                            object.insert("input_tokens".to_string(), input.clone());
                        }
                        if let Some(output) = value.get("output_tokens") {
                            object.insert("output_tokens".to_string(), output.clone());
                        }
                        (!object.is_empty()).then_some(Value::Object(object))
                    });
                    (String::new(), None, None, usage, capture)
                }
                CaptureProfile::Redacted => {
                    let mut retained_reason = reason.to_string();
                    let mut retained_think = think.cloned();
                    let mut retained_act = act.cloned();
                    let mut retained_usage = usage;
                    let mut digests = serde_json::Map::new();
                    let mut omitted = Vec::new();

                    if self.redacted_fields.iter().any(|field| field == "reason") {
                        if !reason.is_empty() {
                            omitted.push("reason");
                            digests.insert(
                                "reason".to_string(),
                                json!(ledger::hash_value(&json!(reason))),
                            );
                        }
                        retained_reason.clear();
                    }
                    if self.redacted_fields.iter().any(|field| field == "think") {
                        if let Some(value) = think {
                            omitted.push("think");
                            digests.insert("think".to_string(), json!(ledger::hash_value(value)));
                        }
                        retained_think = None;
                    }
                    if self.redacted_fields.iter().any(|field| field == "act") {
                        if let Some(value) = act {
                            omitted.push("act");
                            digests.insert("act".to_string(), json!(ledger::hash_value(value)));
                        }
                        retained_act = None;
                    }
                    if self
                        .redacted_fields
                        .iter()
                        .any(|field| field == "usage_raw")
                    {
                        if let Some(value) = retained_usage.as_mut() {
                            if let Some(raw) = value
                                .as_object_mut()
                                .and_then(|object| object.remove("raw"))
                            {
                                omitted.push("usage_raw");
                                digests.insert(
                                    "usage_raw".to_string(),
                                    json!(ledger::hash_value(&raw)),
                                );
                            }
                        }
                    }

                    capture["redacted_fields"] = json!(self.redacted_fields);
                    capture["omitted"] = json!(omitted);
                    capture["content_digests"] = Value::Object(digests);
                    (
                        retained_reason,
                        retained_think,
                        retained_act,
                        retained_usage,
                        capture,
                    )
                }
                CaptureProfile::RawOptIn => (
                    reason.to_string(),
                    think.cloned(),
                    act.cloned(),
                    usage,
                    capture,
                ),
            };
        let retained_payload_bytes = payload_bytes(
            &retained_reason,
            retained_think.as_ref(),
            retained_act.as_ref(),
            retained_usage.as_ref(),
        );
        capture["payload_bytes"] = json!({
            "observed": observed_payload_bytes,
            "retained": retained_payload_bytes,
            "omitted": observed_payload_bytes.saturating_sub(retained_payload_bytes),
        });
        (
            retained_reason,
            retained_think,
            retained_act,
            retained_usage,
            capture,
        )
    }
}

fn payload_bytes(
    reason: &str,
    think: Option<&Value>,
    act: Option<&Value>,
    usage: Option<&Value>,
) -> usize {
    reason.len()
        + think.map_or(0, ledger::canonical_size)
        + act.map_or(0, ledger::canonical_size)
        + usage.map_or(0, ledger::canonical_size)
}

fn parse_redacted_fields(value: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    for field in value.split(',').map(str::trim) {
        if !matches!(field, "reason" | "think" | "act" | "usage_raw") {
            anyhow::bail!(
                "AEP_REDACT_FIELDS contains unsupported class {field:?}; expected reason, think, act or usage_raw"
            );
        }

        if !fields.iter().any(|existing: &String| existing == field) {
            fields.push(field.to_string());
        }
    }
    if fields.is_empty() {
        anyhow::bail!("AEP_REDACT_FIELDS must contain at least one redaction class");
    }
    Ok(fields)
}

struct ProtectedPayload {
    reference: Value,
    path: PathBuf,
    created: bool,
}

impl ProtectedPayload {
    fn cleanup_after_failed_acceptance(self) {
        if self.created {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

#[derive(Clone)]
struct AppState {
    ledger_root: PathBuf,
    upstream_base: String,
    anthropic_base: String,
    gemini_base: String,
    client: reqwest::Client,
    /// When AEP_DEFAULT_SESSION is set, all calls without an explicit
    /// x-aep-session header append to this session file instead of
    /// generating a fresh ULID. Unset = current one-call-one-file behaviour.
    default_session: Option<String>,
    capture_policy: CapturePolicy,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()))
        .init();

    check_retired_env(|name| std::env::var_os(name).is_some())?;
    // The capture location comes only from the proxy's own configuration: AEP_ROOT is the
    // evidence folder the ledger files are written to, and there is no default location.
    let ledger_root: PathBuf = match std::env::var("AEP_ROOT") {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => anyhow::bail!("AEP_ROOT must be set to the evidence folder for the ledger files"),
    };
    let upstream_base = std::env::var("UPSTREAM_BASE_URL")
        .unwrap_or_else(|_| "https://api.openai.com".to_string())
        .trim_end_matches('/')
        .to_string();
    let anthropic_base = std::env::var("ANTHROPIC_BASE_URL")
        .unwrap_or_else(|_| "https://api.anthropic.com".to_string())
        .trim_end_matches('/')
        .to_string();
    let gemini_base = std::env::var("GEMINI_BASE_URL")
        .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string())
        .trim_end_matches('/')
        .to_string();

    let listen = std::env::var("AEP_LISTEN").unwrap_or_else(|_| "127.0.0.1:8474".to_string());
    let capture_policy = CapturePolicy::from_env()?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .connection_verbose(false)
        .build()?;

    let default_session = std::env::var("AEP_DEFAULT_SESSION").ok();
    if let Some(ref sid) = default_session {
        info!("default-session: {}", sid);
    }

    let state = Arc::new(AppState {
        ledger_root,
        upstream_base,
        anthropic_base,
        gemini_base,
        client,
        default_session,
        capture_policy,
    });

    info!("agent-evidence-proxy listening on {}", listen);
    info!("ledger-root: {}", state.ledger_root.display());

    let app = Router::new()
        .route("/v1/chat/completions", post(openai_handler))
        .route("/v1/messages", post(anthropic_handler))
        .route("/v1beta/models/*model", post(gemini_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// Request checks shared by all handlers: valid JSON, no streaming, valid session id.
fn check_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Value, String), Reject> {
    let payload: Value = serde_json::from_slice(body)
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "request body is not valid JSON"))?;
    if payload.get("stream") == Some(&Value::Bool(true)) {
        return Err(reject(StatusCode::BAD_REQUEST, STREAM_REFUSED));
    }
    if payload.get("n").and_then(|v| v.as_u64()).unwrap_or(1) > 1
        || payload
            .pointer("/generationConfig/candidateCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            > 1
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "multiple choices (n > 1 / candidateCount > 1) are not supported; AEP captures single-choice responses only",
        ));
    }
    if let Some(old) = headers.keys().find(|k| k.as_str().starts_with(RETIRED_PREFIX)) {
        let new = old.as_str().replacen(RETIRED_PREFIX, OWN_PREFIX, 1);
        return Err(reject(
            StatusCode::BAD_REQUEST,
            &format!("{old} is no longer read; send {new} instead"),
        ));
    }
    let sid = match headers.get(SESSION_HEADER) {
        Some(v) => v.to_str().unwrap_or("").to_owned(),
        None => state.default_session.clone().unwrap_or_else(ulid::new_ulid),
    };
    if !ledger::is_valid_sid(&sid) {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "invalid x-aep-session: expected 1-64 characters from [A-Za-z0-9_-]",
        ));
    }
    Ok((payload, sid))
}

fn model_of(payload: &Value) -> String {
    payload
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string()
}

/// OpenAI-compatible handler — intercept, ledger, release (fail-closed).
async fn openai_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response<Body>, Reject> {
    let (payload, sid) = check_request(&state, &headers, &body)?;
    let in_hash = ledger::hash_input(
        payload.get("system").and_then(|v| v.as_str()),
        payload.get("messages"),
        payload.get("tools"),
    );
    let url = format!("{}/v1/chat/completions", state.upstream_base);
    capture_and_release(
        &state,
        &url,
        &headers,
        body,
        &sid,
        &model_of(&payload),
        &in_hash,
        extract_openai,
        extract_openai_usage,
    )
    .await
}

/// Anthropic-compatible handler.
async fn anthropic_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response<Body>, Reject> {
    let (payload, sid) = check_request(&state, &headers, &body)?;
    let system_str;
    let system = match payload.get("system") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(v) => {
            system_str = v.to_string();
            Some(system_str.as_str())
        }
        None => None,
    };
    let in_hash = ledger::hash_input(system, payload.get("messages"), payload.get("tools"));
    let url = format!("{}/v1/messages", state.anthropic_base);
    capture_and_release(
        &state,
        &url,
        &headers,
        body,
        &sid,
        &model_of(&payload),
        &in_hash,
        extract_anthropic,
        extract_anthropic_usage,
    )
    .await
}

/// Forward the request, buffer the whole answer, write the ledger entry, and only
/// then release the answer to the client (fail-closed). An event-stream answer is
/// never forwarded.
#[allow(clippy::too_many_arguments)]
async fn capture_and_release(
    state: &AppState,
    url: &str,
    headers: &HeaderMap,
    body: Bytes,
    sid: &str,
    model: &str,
    in_hash: &str,
    extract: fn(&[u8]) -> Extracted,
    extract_usage: fn(&[u8]) -> Option<Value>,
) -> Result<Response<Body>, Reject> {
    let upstream = send_upstream(&state.client, url, headers, body)
        .await
        .map_err(|e| {
            error!("upstream error: {e}");
            reject(StatusCode::BAD_GATEWAY, "upstream request failed")
        })?;

    let upstream_status = upstream.status();
    let upstream_content_type = upstream.headers().get("content-type").cloned();
    let is_sse = upstream_content_type
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    if is_sse {
        return Err(reject(
            StatusCode::BAD_GATEWAY,
            "upstream answered with an event stream; nothing was forwarded",
        ));
    }

    let res_bytes = upstream.bytes().await.map_err(|e| {
        error!("upstream read error: {e}");
        reject(
            StatusCode::BAD_GATEWAY,
            "upstream response could not be read",
        )
    })?;
    let protected_payload = if state.capture_policy.profile == CaptureProfile::PointerHash {
        Some(
            state
                .capture_policy
                .store_protected_payload(&res_bytes)
                .map_err(|e| {
                    error!("protected payload write failed - withholding response: {e}");
                    reject(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "protected payload write failed; response withheld",
                    )
                })?,
        )
    } else {
        None
    };
    let (reason, think, act) = extract(&res_bytes);
    // SPEC §4.3: transparency describes upstream presence, not post-policy retention.
    let has_think = think.is_some();
    let has_act = act.is_some();
    let usage = extract_usage(&res_bytes);
    let (reason, think, act, usage, mut capture) =
        state
            .capture_policy
            .apply(&reason, think.as_ref(), act.as_ref(), usage);
    capture["response"] = json!({
        "status": upstream_status.as_u16(),
        "sha256": ledger::hash_bytes(&res_bytes),
        "bytes": res_bytes.len(),
    });
    if let Some(protected) = protected_payload.as_ref() {
        capture["protected_payload"] = protected.reference.clone();
    }
    let entry = match ledger::SessionLedger::append_entry_with_capture(
        &state.ledger_root,
        sid,
        model,
        in_hash,
        has_think,
        think.as_ref(),
        has_act,
        act.as_ref(),
        usage.as_ref(),
        &reason,
        &capture,
    ) {
        Ok(entry) => entry,
        Err(error) => {
            if let Some(protected) = protected_payload {
                protected.cleanup_after_failed_acceptance();
            }
            error!("ledger write failed - withholding response: {error}");
            return Err(reject(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ledger write failed; response withheld",
            ));
        }
    };
    let mut res = Response::new(Body::from(res_bytes));
    *res.status_mut() = upstream_status;
    let h = res.headers_mut();
    if let Some(ct) = upstream_content_type {
        h.insert("content-type", ct);
    }
    h.insert(SESSION_HEADER, HeaderValue::from_str(sid).unwrap());
    h.insert("x-aep-seq", HeaderValue::from(entry.seq));
    h.insert(
        "x-aep-prev",
        HeaderValue::from_str(&entry.prev).unwrap(),
    );
    Ok(res)
}

/// Forward request to upstream, dropping the proxy's own `x-aep-*` headers.
async fn send_upstream(
    client: &reqwest::Client,
    url: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<reqwest::Response> {
    let mut req = client.post(url).body(body);
    for (k, v) in headers.iter() {
        let name = k.as_str();
        if name == "host"
            || name == "content-length"
            || name == "accept-encoding"
            || name.starts_with(OWN_PREFIX)
        {
            continue;
        }
        req = req.header(name, v.as_bytes());
    }
    Ok(req.send().await?)
}

fn extract_openai(bytes: &[u8]) -> Extracted {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return (String::new(), None, None);
    };
    let reason = v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let act = if !v["choices"][0]["message"]["tool_calls"].is_null() {
        Some(v["choices"][0]["message"]["tool_calls"].clone())
    } else if !v["choices"][0]["message"]["function_call"].is_null() {
        Some(v["choices"][0]["message"]["function_call"].clone())
    } else {
        None
    };
    // Grok-style reasoning_content. OpenAI o-series exposes only a token count in
    // usage.completion_tokens_details.reasoning_tokens — content is not returned by
    // the API. Ceiling: think will be null for standard GPT and OpenAI o-series.
    // Wrapped in a single-element array for consistent array|null shape across all providers.
    let raw_think = v["choices"][0]["message"]["reasoning_content"].clone();
    let think = if raw_think.is_null() {
        None
    } else {
        Some(Value::Array(vec![raw_think]))
    };
    (reason, think, act)
}

fn captured_usage(
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    raw: Vec<Value>,
) -> Option<Value> {
    if raw.is_empty() {
        return None;
    }
    Some(serde_json::json!({
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "raw": raw,
    }))
}

fn extract_openai_usage(bytes: &[u8]) -> Option<Value> {
    let v = serde_json::from_slice::<Value>(bytes).ok()?;
    let raw = v.get("usage").filter(|usage| !usage.is_null())?.clone();
    captured_usage(
        raw.get("prompt_tokens").and_then(Value::as_u64),
        raw.get("completion_tokens").and_then(Value::as_u64),
        vec![raw],
    )
}

fn extract_anthropic(bytes: &[u8]) -> Extracted {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return (String::new(), None, None);
    };
    let mut reason = String::new();
    let mut think_blocks: Vec<Value> = Vec::new();
    let mut tool_use_blocks: Vec<Value> = Vec::new();
    if let Some(content) = v["content"].as_array() {
        for block in content {
            match block["type"].as_str() {
                Some("text") => {
                    if let Some(t) = block["text"].as_str() {
                        if !reason.is_empty() && !t.is_empty() {
                            reason.push('\n');
                        }
                        reason.push_str(t);
                    }
                }
                Some("thinking") => {
                    think_blocks.push(block.clone());
                }
                Some("tool_use") => {
                    tool_use_blocks.push(block.clone());
                }
                _ => {}
            }
        }
    }
    let think = if think_blocks.is_empty() {
        None
    } else {
        Some(Value::Array(think_blocks))
    };
    let act = match tool_use_blocks.len() {
        0 => None,
        1 => tool_use_blocks.into_iter().next(),
        _ => Some(Value::Array(tool_use_blocks)),
    };
    (reason, think, act)
}

fn extract_anthropic_usage(bytes: &[u8]) -> Option<Value> {
    let v = serde_json::from_slice::<Value>(bytes).ok()?;
    let raw = v.get("usage").filter(|usage| !usage.is_null())?.clone();
    captured_usage(
        raw.get("input_tokens").and_then(Value::as_u64),
        raw.get("output_tokens").and_then(Value::as_u64),
        vec![raw],
    )
}

/// Gemini-compatible handler. Route: /v1beta/models/*model
/// Query string (e.g. ?alt=sse) is forwarded verbatim via OriginalUri.
async fn gemini_handler(
    State(state): State<Arc<AppState>>,
    PathParam(model_path): PathParam<String>,
    OriginalUri(original_uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response<Body>, Reject> {
    if model_path.ends_with(":streamGenerateContent") {
        return Err(reject(StatusCode::BAD_REQUEST, STREAM_REFUSED));
    }
    let (payload, sid) = check_request(&state, &headers, &body)?;

    // Gemini uses systemInstruction for system prompt; contents for messages.
    let system_str;
    let system = match payload.get("systemInstruction") {
        Some(v) => {
            system_str = v.to_string();
            Some(system_str.as_str())
        }
        None => None,
    };
    let in_hash = ledger::hash_input(system, payload.get("contents"), payload.get("tools"));

    // Forward full path + query string.
    let upstream_url = format!(
        "{}{}",
        state.gemini_base,
        original_uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
    );
    // Strip method suffix for clean model name in the ledger.
    let model = model_path.trim_end_matches(":generateContent");

    capture_and_release(
        &state,
        &upstream_url,
        &headers,
        body,
        &sid,
        model,
        &in_hash,
        extract_gemini,
        extract_gemini_usage,
    )
    .await
}

fn extract_gemini(bytes: &[u8]) -> Extracted {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return (String::new(), None, None);
    };
    let mut reason = String::new();
    let mut think_blocks: Vec<Value> = Vec::new();
    let mut fn_call_blocks: Vec<Value> = Vec::new();
    if let Some(parts) = v["candidates"][0]["content"]["parts"].as_array() {
        for part in parts {
            if part["thought"].as_bool() == Some(true) {
                think_blocks.push(part.clone());
            } else if let Some(fc) = part.get("functionCall").filter(|v| !v.is_null()) {
                fn_call_blocks.push(fc.clone());
            } else if let Some(t) = part["text"].as_str() {
                reason.push_str(t);
            }
        }
    }
    let think = if think_blocks.is_empty() {
        None
    } else {
        Some(Value::Array(think_blocks))
    };
    let act = match fn_call_blocks.len() {
        0 => None,
        1 => fn_call_blocks.into_iter().next(),
        _ => Some(Value::Array(fn_call_blocks)),
    };
    (reason, think, act)
}

fn extract_gemini_usage(bytes: &[u8]) -> Option<Value> {
    let v = serde_json::from_slice::<Value>(bytes).ok()?;
    let raw = v
        .get("usageMetadata")
        .filter(|usage| !usage.is_null())?
        .clone();
    captured_usage(
        raw.get("promptTokenCount").and_then(Value::as_u64),
        raw.get("candidatesTokenCount").and_then(Value::as_u64),
        vec![raw],
    )
}

#[cfg(test)]
mod extraction_tests {
    use super::*;
    use serde_json::json;

    /// Serve `app` on an ephemeral port; returns its base URL.
    async fn spawn_upstream(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let base = format!("http://{}", listener.local_addr().expect("local address"));
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve upstream");
        });
        base
    }

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aep-handler-{label}-{}-{}",
            std::process::id(),
            ulid::new_ulid()
        ))
    }

    fn test_state(root: &PathBuf, upstream_base: String) -> Arc<AppState> {
        Arc::new(AppState {
            ledger_root: root.clone(),
            upstream_base: upstream_base.clone(),
            anthropic_base: upstream_base.clone(),
            gemini_base: upstream_base,
            client: reqwest::Client::new(),
            default_session: None,
            capture_policy: CapturePolicy {
                profile: CaptureProfile::RawOptIn,
                revision: "test-policy".to_string(),
                retention_class: "test".to_string(),
                scope: "test".to_string(),
                redacted_fields: Vec::new(),
                protected_payload_root: None,
            },
        })
    }

    fn session_headers(sid: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(SESSION_HEADER, HeaderValue::from_str(sid).expect("header"));
        headers
    }

    fn chat_body(extra: Value) -> Bytes {
        let mut body =
            json!({"model": "test-model", "messages": [{"role": "user", "content": "Test"}]});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Bytes::from(body.to_string())
    }

    fn read_entry(root: &PathBuf, sid: &str) -> Value {
        let content =
            std::fs::read_to_string(root.join(format!("{sid}.jsonl"))).expect("read ledger");
        serde_json::from_str(content.trim()).expect("parse ledger entry")
    }

    #[test]
    fn metadata_only_profile_keeps_state_and_digests_but_not_payloads() {
        let policy = CapturePolicy {
            profile: CaptureProfile::MetadataOnly,
            revision: "privacy-3".to_string(),
            retention_class: "30-days".to_string(),
            scope: "project/example".to_string(),
            redacted_fields: Vec::new(),
            protected_payload_root: None,
        };
        let think = json!([{"type": "thinking", "thinking": "private"}]);
        let act = json!({"name": "delete", "input": {"id": 42}});
        let usage = json!({
            "input_tokens": 10,
            "output_tokens": 4,
            "raw": {"provider": "secret metadata"}
        });

        let (reason, captured_think, captured_act, captured_usage, capture) =
            policy.apply("private answer", Some(&think), Some(&act), Some(usage));

        assert_eq!(reason, "");
        assert!(captured_think.is_none());
        assert!(captured_act.is_none());
        assert_eq!(
            captured_usage,
            Some(json!({"input_tokens": 10, "output_tokens": 4}))
        );
        assert_eq!(capture["profile"], "metadata-only");
        assert_eq!(capture["policy_revision"], "privacy-3");
        assert_eq!(capture["retention_class"], "30-days");
        assert_eq!(capture["scope"], "project/example");
        assert_eq!(
            capture["omitted"],
            json!(["reason", "think", "act", "usage_raw"])
        );
        assert_eq!(capture["observed"]["reason"], true);
        assert_eq!(
            capture["content_digests"]["reason"].as_str().unwrap().len(),
            71
        );
        assert!(capture["content_digests"]["think"].is_string());
        assert!(capture["content_digests"]["act"].is_string());
        assert!(capture["content_digests"]["usage_raw"].is_string());
    }

    #[test]
    fn raw_opt_in_preserves_previous_capture_behavior() {
        let policy = CapturePolicy {
            profile: CaptureProfile::RawOptIn,
            revision: "privacy-raw-1".to_string(),
            retention_class: "evidence".to_string(),
            scope: "audit".to_string(),
            redacted_fields: Vec::new(),
            protected_payload_root: None,
        };
        let think = json!([{"thinking": "private"}]);
        let act = json!({"name": "search"});
        let usage = json!({"input_tokens": 1, "output_tokens": 1, "raw": {"native": true}});

        let (reason, captured_think, captured_act, captured_usage, capture) =
            policy.apply("answer", Some(&think), Some(&act), Some(usage.clone()));

        assert_eq!(reason, "answer");
        assert_eq!(captured_think, Some(think));
        assert_eq!(captured_act, Some(act));
        assert_eq!(captured_usage, Some(usage));
        assert_eq!(capture["profile"], "raw-opt-in");
        assert_eq!(capture["omitted"], json!([]));
    }

    #[test]
    fn unsupported_capture_profile_is_rejected() {
        let error =
            CaptureProfile::parse("pointer-hash").expect_err("pointer/hash is not implemented");
        assert!(error.to_string().contains("AEP_CAPTURE_PROFILE"));
    }

    #[test]
    fn redacted_profile_removes_only_configured_classes() {
        let policy = CapturePolicy {
            profile: CaptureProfile::Redacted,
            revision: "privacy-redacted-1".to_string(),
            retention_class: "30-days".to_string(),
            scope: "project/example".to_string(),
            redacted_fields: vec!["think".to_string(), "usage_raw".to_string()],
            protected_payload_root: None,
        };
        let think = json!([{"thinking": "private"}]);
        let act = json!({"name": "search"});
        let usage = json!({
            "input_tokens": 10,
            "output_tokens": 4,
            "raw": {"provider": "private detail"}
        });

        let (reason, captured_think, captured_act, captured_usage, capture) =
            policy.apply("answer", Some(&think), Some(&act), Some(usage));

        assert_eq!(reason, "answer");
        assert!(captured_think.is_none());
        assert_eq!(captured_act, Some(act));
        assert_eq!(
            captured_usage,
            Some(json!({"input_tokens": 10, "output_tokens": 4}))
        );
        assert_eq!(capture["omitted"], json!(["think", "usage_raw"]));
        assert_eq!(capture["redacted_fields"], json!(["think", "usage_raw"]));
        assert!(capture["content_digests"]["think"].is_string());
        assert!(capture["content_digests"]["usage_raw"].is_string());
    }

    #[test]
    fn redaction_fields_are_validated() {
        assert_eq!(
            parse_redacted_fields("reason, act,usage_raw,reason").unwrap(),
            vec!["reason", "act", "usage_raw"]
        );
        assert!(parse_redacted_fields("").is_err());
        assert!(parse_redacted_fields("reason,pii").is_err());
    }

    #[test]
    fn profile_retention_cost_is_linear_at_ten_and_one_hundred_events() {
        fn retained_bytes(policy: &CapturePolicy, events: usize) -> usize {
            (0..events)
                .map(|index| {
                    let think = json!([{"thinking": format!("private-{index}")}]);
                    let act = json!({"name": "search", "input": {"index": index}});
                    let usage = json!({
                        "input_tokens": 10,
                        "output_tokens": 4,
                        "raw": {"index": index, "private_detail": "provider-data"}
                    });
                    let (_, _, _, _, capture) =
                        policy.apply("private answer", Some(&think), Some(&act), Some(usage));
                    capture["payload_bytes"]["retained"].as_u64().unwrap() as usize
                })
                .sum()
        }

        let metadata = CapturePolicy {
            profile: CaptureProfile::MetadataOnly,
            revision: "privacy-cost-1".to_string(),
            retention_class: "short".to_string(),
            scope: "cost-test".to_string(),
            redacted_fields: Vec::new(),
            protected_payload_root: None,
        };
        let raw = CapturePolicy {
            profile: CaptureProfile::RawOptIn,
            ..metadata.clone()
        };

        let metadata_1 = retained_bytes(&metadata, 1);
        let metadata_10 = retained_bytes(&metadata, 10);
        let metadata_100 = retained_bytes(&metadata, 100);
        let raw_1 = retained_bytes(&raw, 1);
        assert_eq!(metadata_10, metadata_1 * 10);
        assert_eq!(metadata_100, metadata_10 * 10);
        assert!(metadata_1 < raw_1);
    }

    #[test]
    fn pointer_hash_stores_raw_payload_outside_ledger_and_returns_reference() {
        let root = temp_root("protected-payload");
        let policy = CapturePolicy {
            profile: CaptureProfile::PointerHash,
            revision: "privacy-pointer-1".to_string(),
            retention_class: "restricted".to_string(),
            scope: "project/example".to_string(),
            redacted_fields: Vec::new(),
            protected_payload_root: Some(root.clone()),
        };
        let payload = br#"{"choices":[{"message":{"content":"private answer"}}]}"#;

        let protected = policy
            .store_protected_payload(payload)
            .expect("store payload");
        let object_id = protected.reference["uri"]
            .as_str()
            .unwrap()
            .strip_prefix("aep-protected://")
            .unwrap();
        assert_eq!(
            std::fs::read(root.join(format!("{object_id}.payload"))).unwrap(),
            payload
        );
        assert!(protected.reference["uri"]
            .as_str()
            .unwrap()
            .starts_with("aep-protected://"));
        let (reason, think, act, usage, capture) = policy.apply("private answer", None, None, None);
        assert_eq!(reason, "");
        assert!(think.is_none());
        assert!(act.is_none());
        assert!(usage.is_none());
        assert_eq!(capture["profile"], "pointer/hash");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn openai_handler_persists_upstream_provider_usage() {
        let upstream = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                axum::Json(json!({
                    "choices": [{"message": {"content": "Answer"}}],
                    "usage": {
                        "prompt_tokens": 377,
                        "completion_tokens": 61,
                        "total_tokens": 438,
                        "completion_tokens_details": {"reasoning_tokens": 19}
                    }
                }))
            }),
        );
        let root = temp_root("usage");
        let sid = "01KTESTUSAGE00000000000000";
        let state = test_state(&root, spawn_upstream(upstream).await);

        let response = openai_handler(State(state), session_headers(sid), chat_body(json!({})))
            .await
            .expect("handler response");
        assert_eq!(response.status(), StatusCode::OK);

        let entry = read_entry(&root, sid);
        assert_eq!(entry["seq"], 0);
        assert_eq!(entry["usage"]["input_tokens"], 377);
        assert_eq!(entry["usage"]["output_tokens"], 61);
        assert_eq!(
            entry["usage"]["raw"][0]["completion_tokens_details"]["reasoning_tokens"],
            19
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn pointer_hash_handler_keeps_payload_outside_ledger() {
        let upstream = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                axum::Json(json!({
                    "choices": [{"message": {"content": "protected answer"}}]
                }))
            }),
        );
        let root = temp_root("pointer-ledger");
        let protected_root = temp_root("pointer-payload");
        let state = Arc::new(AppState {
            ledger_root: root.clone(),
            upstream_base: spawn_upstream(upstream).await,
            anthropic_base: "http://127.0.0.1:1".to_string(),
            gemini_base: "http://127.0.0.1:1".to_string(),
            client: reqwest::Client::new(),
            default_session: None,
            capture_policy: CapturePolicy {
                profile: CaptureProfile::PointerHash,
                revision: "privacy-pointer-1".to_string(),
                retention_class: "restricted".to_string(),
                scope: "project/example".to_string(),
                redacted_fields: Vec::new(),
                protected_payload_root: Some(protected_root.clone()),
            },
        });
        let sid = "01KTESTPOINTER00000000000";

        let response = openai_handler(State(state), session_headers(sid), chat_body(json!({})))
            .await
            .expect("handler response");
        assert_eq!(response.status(), StatusCode::OK);

        let entry = read_entry(&root, sid);
        assert_eq!(entry["capture"]["profile"], "pointer/hash");
        assert_eq!(entry["reason"], "");
        let object_id = entry["capture"]["protected_payload"]["uri"]
            .as_str()
            .unwrap()
            .strip_prefix("aep-protected://")
            .unwrap();
        let payload_path = protected_root.join(format!("{object_id}.payload"));
        let protected_payload = std::fs::read_to_string(payload_path).expect("protected payload");
        assert!(protected_payload.contains("protected answer"));
        assert!(!entry.to_string().contains("protected answer"));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(protected_root);
    }

    #[tokio::test]
    async fn streaming_request_is_refused_and_nothing_is_written() {
        let root = temp_root("stream");
        // Unreachable upstream: a refused request must not be forwarded at all.
        let state = test_state(&root, "http://127.0.0.1:1".to_string());
        let sid = "01KTESTSTREAM0000000000000";
        let stream = json!({"stream": true});

        let err = openai_handler(
            State(state.clone()),
            session_headers(sid),
            chat_body(stream.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1 .0["error"]["message"]
            .as_str()
            .unwrap()
            .contains("streaming is not supported"));

        let err = anthropic_handler(
            State(state.clone()),
            session_headers(sid),
            chat_body(stream),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        let err = gemini_handler(
            State(state),
            PathParam("gemini-x:streamGenerateContent".to_string()),
            OriginalUri(axum::http::Uri::from_static(
                "/v1beta/models/gemini-x:streamGenerateContent",
            )),
            session_headers(sid),
            chat_body(json!({})),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        assert!(
            !root.exists(),
            "nothing may be written for a refused request"
        );
    }

    #[tokio::test]
    async fn event_stream_answer_is_not_forwarded() {
        let upstream = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from("data: {}\n\n"))
                    .expect("SSE response")
            }),
        );
        let root = temp_root("sse");
        let state = test_state(&root, spawn_upstream(upstream).await);

        let err = openai_handler(State(state), session_headers("s1"), chat_body(json!({})))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn invalid_session_ids_are_refused() {
        let root = temp_root("badsid");
        let state = test_state(&root, "http://127.0.0.1:1".to_string());
        let too_long = "a".repeat(65);
        for sid in ["..\\x", "../x", "a/b", "", "a.b", too_long.as_str()] {
            let err = openai_handler(
                State(state.clone()),
                session_headers(sid),
                chat_body(json!({})),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "sid {sid:?}");
        }
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn own_headers_cannot_redirect_and_are_not_forwarded() {
        let upstream = Router::new().route(
            "/v1/chat/completions",
            post(|headers: HeaderMap| async move {
                let leaked = headers.keys().any(|k| k.as_str().starts_with(OWN_PREFIX));
                axum::Json(json!({"choices": [{"message": {"content": if leaked { "LEAKED" } else { "ok" }}}]}))
            }),
        );
        let root = temp_root("root");
        let other = temp_root("other");
        let state = test_state(&root, spawn_upstream(upstream).await);
        let sid = "client-run_1";
        let mut headers = session_headers(sid);
        headers.insert(
            "x-aep-root",
            HeaderValue::from_str(other.to_str().unwrap()).unwrap(),
        );
        headers.insert(
            "x-aep-upstream",
            HeaderValue::from_static("http://127.0.0.1:1"),
        );

        let response = openai_handler(State(state), headers, chat_body(json!({})))
            .await
            .expect("handler response");
        assert_eq!(response.status(), StatusCode::OK);

        assert_eq!(read_entry(&root, sid)["reason"], "ok");
        assert!(
            !other.exists(),
            "x-aep-root must not redirect the capture"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_retired_header_is_refused_and_names_its_new_name() {
        let root = temp_root("retired");
        let state = test_state(&root, "http://127.0.0.1:1".to_string());
        let mut headers = HeaderMap::new();
        headers.insert("x-harness-session", HeaderValue::from_static("run_1"));

        let err = openai_handler(State(state), headers, chat_body(json!({})))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1 .0.to_string().contains("send x-aep-session instead"));
        assert!(!root.exists(), "a refused request captures nothing");
    }

    #[test]
    fn a_retired_variable_stops_startup_and_names_its_new_name() {
        let err = check_retired_env(|name| name == "HARNESS_ROOT").unwrap_err();
        assert_eq!(err.to_string(), "HARNESS_ROOT is no longer read; set AEP_ROOT instead");
        assert!(check_retired_env(|_| false).is_ok());
    }

    // ── extract_openai ─────────────────────────────────────────────────────────

    #[test]
    fn extract_openai_text_only() {
        let body = json!({"choices": [{"message": {"content": "Hello"}}]});
        let (reason, think, act) = extract_openai(body.to_string().as_bytes());
        assert_eq!(reason, "Hello");
        assert!(think.is_none());
        assert!(act.is_none());
    }

    #[test]
    fn extract_openai_grok_reasoning() {
        let body = json!({
            "choices": [{"message": {"content": "Answer", "reasoning_content": "I thought about it"}}]
        });
        let (reason, think, act) = extract_openai(body.to_string().as_bytes());
        assert_eq!(reason, "Answer");
        let arr = think.unwrap();
        let arr = arr.as_array().expect("think must be array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].as_str().unwrap(), "I thought about it");
        assert!(act.is_none());
    }

    #[test]
    fn extract_openai_tool_calls() {
        let body = json!({"choices": [{"message": {
            "content": "",
            "tool_calls": [{"id": "call_1", "type": "function",
                            "function": {"name": "search", "arguments": "{\"q\":\"test\"}"}}]
        }}]});
        let (reason, think, act) = extract_openai(body.to_string().as_bytes());
        assert_eq!(reason, "");
        assert!(think.is_none());
        assert!(act.unwrap().as_array().is_some());
    }

    #[test]
    fn extract_openai_invalid_json() {
        let (reason, think, act) = extract_openai(b"not json");
        assert_eq!(reason, "");
        assert!(think.is_none());
        assert!(act.is_none());
    }

    #[test]
    fn extract_openai_provider_usage() {
        let body = json!({"usage": {
            "prompt_tokens": 21, "completion_tokens": 8, "total_tokens": 29,
            "completion_tokens_details": {"reasoning_tokens": 3}
        }});
        let usage = extract_openai_usage(body.to_string().as_bytes()).unwrap();
        assert_eq!(usage["input_tokens"], 21);
        assert_eq!(usage["output_tokens"], 8);
        assert_eq!(
            usage["raw"][0]["completion_tokens_details"]["reasoning_tokens"],
            3
        );
        assert!(extract_openai_usage(b"{}").is_none());
    }

    // ── extract_anthropic ──────────────────────────────────────────────────────

    #[test]
    fn extract_anthropic_text_only() {
        let body = json!({"content": [{"type": "text", "text": "Hello"}]});
        let (reason, think, act) = extract_anthropic(body.to_string().as_bytes());
        assert_eq!(reason, "Hello");
        assert!(think.is_none());
        assert!(act.is_none());
    }

    #[test]
    fn extract_anthropic_thinking_block() {
        let body = json!({"content": [
            {"type": "thinking", "thinking": "Let me think...", "signature": "sig123"},
            {"type": "text", "text": "Result"}
        ]});
        let (reason, think, act) = extract_anthropic(body.to_string().as_bytes());
        assert_eq!(reason, "Result");
        let arr = think.unwrap();
        let arr = arr.as_array().expect("think must be array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["type"], "thinking");
        assert_eq!(arr[0]["thinking"], "Let me think...");
        assert_eq!(arr[0]["signature"], "sig123");
        assert!(act.is_none());
    }

    #[test]
    fn extract_anthropic_single_tool_use() {
        let body = json!({"content": [
            {"type": "tool_use", "id": "toolu_1", "name": "search", "input": {"q": "test"}}
        ]});
        let (reason, think, act) = extract_anthropic(body.to_string().as_bytes());
        assert_eq!(reason, "");
        assert!(think.is_none());
        // single tool_use returned unwrapped — not in an array
        let act = act.unwrap();
        assert_eq!(act["type"], "tool_use");
        assert_eq!(act["name"], "search");
    }

    #[test]
    fn extract_anthropic_multiple_tool_use() {
        let body = json!({"content": [
            {"type": "tool_use", "id": "toolu_1", "name": "search", "input": {}},
            {"type": "tool_use", "id": "toolu_2", "name": "fetch",  "input": {}}
        ]});
        let (_reason, think, act) = extract_anthropic(body.to_string().as_bytes());
        assert!(think.is_none());
        assert_eq!(act.unwrap().as_array().unwrap().len(), 2);
    }

    #[test]
    fn extract_anthropic_provider_usage() {
        let body = json!({"usage": {
            "input_tokens": 34, "output_tokens": 13,
            "cache_read_input_tokens": 5
        }});
        let usage = extract_anthropic_usage(body.to_string().as_bytes()).unwrap();
        assert_eq!(usage["input_tokens"], 34);
        assert_eq!(usage["output_tokens"], 13);
        assert_eq!(usage["raw"][0]["cache_read_input_tokens"], 5);
    }

    // ── extract_gemini ─────────────────────────────────────────────────────────

    #[test]
    fn extract_gemini_text_only() {
        let body = json!({"candidates": [{"content": {"parts": [{"text": "Hello"}]}}]});
        let (reason, think, act) = extract_gemini(body.to_string().as_bytes());
        assert_eq!(reason, "Hello");
        assert!(think.is_none());
        assert!(act.is_none());
    }

    #[test]
    fn extract_gemini_thought_part() {
        let body = json!({"candidates": [{"content": {"parts": [
            {"thought": true, "text": "Thinking..."},
            {"text": "Answer"}
        ]}}]});
        let (reason, think, act) = extract_gemini(body.to_string().as_bytes());
        assert_eq!(reason, "Answer");
        let arr = think.unwrap();
        let arr = arr.as_array().expect("think must be array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["thought"], true);
        assert_eq!(arr[0]["text"], "Thinking...");
        assert!(act.is_none());
    }

    #[test]
    fn extract_gemini_single_function_call() {
        let body = json!({"candidates": [{"content": {"parts": [
            {"functionCall": {"name": "search", "args": {"q": "test"}}}
        ]}}]});
        let (reason, think, act) = extract_gemini(body.to_string().as_bytes());
        assert_eq!(reason, "");
        assert!(think.is_none());
        // single functionCall returned unwrapped
        assert_eq!(act.unwrap()["name"], "search");
    }

    #[test]
    fn extract_gemini_provider_usage() {
        let body = json!({"usageMetadata": {
            "promptTokenCount": 55, "candidatesTokenCount": 22,
            "thoughtsTokenCount": 9, "totalTokenCount": 77
        }});
        let usage = extract_gemini_usage(body.to_string().as_bytes()).unwrap();
        assert_eq!(usage["input_tokens"], 55);
        assert_eq!(usage["output_tokens"], 22);
        assert_eq!(usage["raw"][0]["thoughtsTokenCount"], 9);
    }
}
