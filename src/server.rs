#![forbid(unsafe_code)]

use crate::benchmark::{available_suite_ids, run_benchmark_suite, save_benchmark_report};
use crate::mcp_client::redact_secrets;
use crate::orchestrator::run_standalone_assay;
use crate::pillars::{
    probe_all_pillars, run_custodian_native_incidents, running_binary_sha256, PillarPaths,
};
use crate::types::{
    AssayReceipt, AssayRequest, BenchmarkReport, TriadSystemStatus, TRIAD_SCHEMA_VERSION,
    TRIAD_VERSION,
};
use anyhow::{anyhow, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};

const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLES_CSS: &str = include_str!("ui/styles.css");
const APP_JS: &str = include_str!("ui/app.js");

const MAX_IN_MEMORY_RUNS: usize = 64;
const MAX_RUNS_LOG_BYTES: u64 = 8 * 1024 * 1024;

struct BenchmarkRunGuard(Arc<AtomicBool>);

impl Drop for BenchmarkRunGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
pub struct ServerState {
    pub paths: PillarPaths,
    pub data_dir: PathBuf,
    pub runs: Arc<RwLock<Vec<AssayReceipt>>>,
    pub latest_benchmark: Arc<RwLock<Option<BenchmarkReport>>>,
    pub benchmark_running: Arc<AtomicBool>,
    pub job_semaphore: Arc<Semaphore>,
    pub bound_port: u16,
}

impl ServerState {
    pub fn new(paths: PillarPaths, data_dir: PathBuf, bound_port: u16) -> Self {
        let latest_path = data_dir.join("latest_benchmark.json");
        let loaded_bench = fs::read_to_string(&latest_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<BenchmarkReport>(&raw).ok());

        let runs_path = data_dir.join("runs.jsonl");
        let mut loaded_runs = Vec::new();
        if let Ok(raw) = fs::read_to_string(&runs_path) {
            for line in raw.lines() {
                if let Ok(rec) = serde_json::from_str::<AssayReceipt>(line) {
                    loaded_runs.push(rec);
                }
            }
            if loaded_runs.len() > MAX_IN_MEMORY_RUNS {
                let keep_from = loaded_runs.len() - MAX_IN_MEMORY_RUNS;
                loaded_runs.drain(0..keep_from);
            }
        }

        Self {
            paths,
            data_dir,
            runs: Arc::new(RwLock::new(loaded_runs)),
            latest_benchmark: Arc::new(RwLock::new(loaded_bench)),
            benchmark_running: Arc::new(AtomicBool::new(false)),
            job_semaphore: Arc::new(Semaphore::new(2)),
            bound_port,
        }
    }

    async fn record_run(&self, mut receipt: AssayReceipt) {
        // Scrub user-controlled and pillar-echoed string fields before persisting to memory or JSONL ledger
        receipt.label = redact_secrets(&receipt.label);
        receipt.summary = redact_secrets(&receipt.summary);
        receipt.arbitration_notes = receipt
            .arbitration_notes
            .into_iter()
            .map(|n| redact_secrets(&n))
            .collect();
        for p in &mut receipt.pillars {
            p.brief = redact_secrets(&p.brief);
            p.signals = p.signals.iter().map(|s| redact_secrets(s)).collect();
            p.error = p.error.as_ref().map(|e| redact_secrets(e));
        }

        let mut runs = self.runs.write().await;
        runs.push(receipt.clone());
        if runs.len() > MAX_IN_MEMORY_RUNS {
            let drain = runs.len() - MAX_IN_MEMORY_RUNS;
            runs.drain(0..drain);
        }
        drop(runs);

        if let Err(err) = fs::create_dir_all(&self.data_dir) {
            eprintln!("[triad-gate] failed creating data dir: {err}");
            return;
        }
        let path = self.data_dir.join("runs.jsonl");
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() >= MAX_RUNS_LOG_BYTES {
                let rotated = self.data_dir.join("runs.jsonl.1");
                let _ = fs::rename(&path, rotated);
            }
        }
        if let Ok(line) = serde_json::to_string(&receipt) {
            use std::io::Write;
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(file, "{line}");
            }
        }
    }
}

pub fn is_valid_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("[::1]") {
        if trimmed == "[::1]" {
            return true;
        }
        return trimmed
            .strip_prefix("[::1]:")
            .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    if let Some((name, port)) = trimmed.split_once(':') {
        matches!(name, "localhost" | "127.0.0.1") && !port.is_empty() && port.parse::<u16>().is_ok()
    } else {
        matches!(trimmed.as_str(), "localhost" | "127.0.0.1")
    }
}

pub fn is_allowed_loopback_origin(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('/');
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    is_valid_loopback_host(authority)
}

async fn host_and_csrf_guard(req: Request<Body>, next: Next) -> Response {
    let headers = req.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_valid_loopback_host);
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Rejected non-loopback Host header (DNS rebinding protection)" })),
        )
            .into_response();
    }

    if matches!(*req.method(), Method::POST | Method::PUT | Method::DELETE) {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            let sfs_l = sfs.trim().to_ascii_lowercase();
            if sfs_l != "same-origin" && sfs_l != "none" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Rejected cross-site Sec-Fetch-Site request" })),
                )
                    .into_response();
            }
        }
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            if !is_allowed_loopback_origin(origin) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Rejected non-loopback Origin header" })),
                )
                    .into_response();
            }
        }
    }

    next.run(req).await
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'",
        ),
    );
    resp
}

pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/", get(ui_index))
        .route("/styles.css", get(ui_styles))
        .route("/app.js", get(ui_app_js))
        .route("/api/health", get(api_health))
        .route("/api/status", get(api_status))
        .route("/api/suites", get(api_suites))
        .route("/api/runs", get(api_runs))
        .route("/api/assay", post(api_assay))
        .route("/api/benchmark/latest", get(api_benchmark_latest))
        .route("/api/benchmark/run", post(api_benchmark_run))
        .route("/api/incidents/custodian", post(api_custodian_incidents))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn(host_and_csrf_guard))
        .with_state(state)
}

pub async fn serve_dashboard(paths: PillarPaths, data_dir: PathBuf, port: u16) -> Result<()> {
    let state = ServerState::new(paths, data_dir, port);
    let app = build_router(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow!("failed binding 127.0.0.1:{port}: {e}"))?;
    println!("Triad Gate Control Plane listening on http://127.0.0.1:{port}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("[triad-gate] ctrl_c handler error: {err}");
    }
}

async fn ui_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn ui_styles() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    (headers, STYLES_CSS)
}

async fn ui_app_js() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    (headers, APP_JS)
}

async fn api_health(State(state): State<ServerState>) -> Json<Value> {
    let running = state.benchmark_running.load(Ordering::Acquire);
    Json(json!({
        "status": "ok",
        "schema_version": TRIAD_SCHEMA_VERSION,
        "version": TRIAD_VERSION,
        "binary_sha256": running_binary_sha256(),
        "port": state.bound_port,
        "benchmark_running": running,
        "timestamp_utc": Utc::now().to_rfc3339()
    }))
}

async fn api_status(State(state): State<ServerState>) -> Json<TriadSystemStatus> {
    let pillars = probe_all_pillars(&state.paths).await;
    let all_healthy = pillars.iter().all(|p| p.healthy);
    let total_runs = state.runs.read().await.len();
    let latest_bench = state
        .latest_benchmark
        .read()
        .await
        .as_ref()
        .map(BenchmarkReport::headline);

    Json(TriadSystemStatus {
        schema_version: TRIAD_SCHEMA_VERSION.to_string(),
        orchestrator_version: TRIAD_VERSION.to_string(),
        orchestrator_sha256: running_binary_sha256(),
        timestamp_utc: Utc::now().to_rfc3339(),
        all_healthy,
        pillars,
        total_runs_logged: total_runs,
        latest_benchmark_summary: latest_bench,
    })
}

async fn api_suites() -> Json<Value> {
    Json(json!({ "suites": available_suite_ids() }))
}

async fn api_runs(State(state): State<ServerState>) -> Json<Value> {
    let runs = state.runs.read().await;
    let rev: Vec<&AssayReceipt> = runs.iter().rev().collect();
    Json(json!({ "count": rev.len(), "runs": rev }))
}

fn lexical_collapse_slashes(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    if let Some(stripped) = s.strip_prefix("//?/UNC/") {
        s = format!("//{stripped}");
    } else if let Some(stripped) = s.strip_prefix("//?/") {
        s = stripped.to_string();
    }
    let has_leading_double = s.starts_with("//");
    let has_leading_single = !has_leading_double && s.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let can_pop = match parts.last() {
                None => false,
                Some(last) if parts.len() == 1 && last.ends_with(':') => false,
                Some(_) => true,
            };
            if can_pop {
                parts.pop();
            }
            continue;
        }
        parts.push(seg);
    }
    let joined = parts.join("/");
    let rebuilt = if has_leading_double {
        format!("//{joined}")
    } else if has_leading_single {
        format!("/{joined}")
    } else {
        joined
    };
    rebuilt.trim_end_matches('/').to_ascii_lowercase()
}

fn canonical_normalize_for_policy(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let input_path = Path::new(trimmed);
    let mut existing = input_path.to_path_buf();
    let mut tail_parts: Vec<String> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&existing) {
            let mut full = canon;
            for part in tail_parts.iter().rev() {
                full.push(part);
            }
            return Some(lexical_collapse_slashes(&full.to_string_lossy()));
        }
        if let Some(name) = existing.file_name() {
            tail_parts.push(name.to_string_lossy().into_owned());
            if !existing.pop() {
                return None;
            }
        } else {
            return None;
        }
    }
}

fn candidate_policy_forms(raw: &str) -> Vec<String> {
    let mut forms = Vec::new();
    let lex = lexical_collapse_slashes(raw);
    if !lex.is_empty() {
        forms.push(lex);
    }
    if let Some(canon) = canonical_normalize_for_policy(raw) {
        if !canon.is_empty() && !forms.contains(&canon) {
            forms.push(canon);
        }
    }
    forms
}

/// Denies verification of sensitive OS roots, credential directories, and operator-configured
/// `TRIAD_DENIED_PATHS` prefixes across HTTP, CLI, and MCP entry points.
pub fn is_forbidden_repo_path(raw: &str) -> bool {
    let forms = candidate_policy_forms(raw);
    if forms.is_empty() {
        return false;
    }
    let system_prefixes = [
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/boot",
        "/var/run",
    ];
    let forbidden_segments = [
        "/.ssh",
        "/.aws",
        "/.gnupg",
        "/.custodian-seal",
        "/.gemini",
        "/.kube",
        "/.config/gcloud",
        "/appdata",
    ];

    let mut denied_prefixes: Vec<String> = Vec::new();
    if let Ok(extra) = std::env::var("TRIAD_DENIED_PATHS") {
        for entry in extra.split([';', ',']) {
            for p in candidate_policy_forms(entry) {
                if !denied_prefixes.contains(&p) {
                    denied_prefixes.push(p);
                }
            }
        }
    }

    forms.iter().any(|norm| {
        system_prefixes
            .iter()
            .any(|p| norm == *p || norm.starts_with(&format!("{p}/")))
            || denied_prefixes
                .iter()
                .any(|p| norm == p || norm.starts_with(&format!("{p}/")))
            || forbidden_segments.iter().any(|seg| norm.contains(seg))
    })
}

async fn api_assay(
    State(state): State<ServerState>,
    Json(req): Json<AssayRequest>,
) -> impl IntoResponse {
    if let Some(ref rp) = req.repo_path {
        let trimmed = rp.trim();
        if !trimmed.is_empty() {
            if is_forbidden_repo_path(trimmed) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Repository path blocked by workspace exclusion policy" })),
                )
                    .into_response();
            }
            if !Path::new(trimmed).exists() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Repository path does not exist: {trimmed}") })),
                )
                    .into_response();
            }
        }
    }

    let Ok(_permit) = state.job_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Another verification or benchmark job is active; retry shortly" })),
        )
            .into_response();
    };

    match run_standalone_assay(&state.paths, &req).await {
        Ok(receipt) => {
            state.record_run(receipt.clone()).await;
            (StatusCode::OK, Json(json!(receipt))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn api_benchmark_latest(State(state): State<ServerState>) -> impl IntoResponse {
    let running = state.benchmark_running.load(Ordering::Acquire);
    let latest = state.latest_benchmark.read().await.clone();
    match latest {
        Some(rep) => (
            StatusCode::OK,
            Json(json!({ "available": true, "running": running, "report": rep })),
        )
            .into_response(),
        None => (
            StatusCode::OK,
            Json(json!({ "available": false, "running": running, "report": null })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct BenchRunRequest {
    #[serde(default = "default_profile")]
    profile: String,
    #[serde(default)]
    suite: Option<String>,
}

fn default_profile() -> String {
    "fast".to_string()
}

async fn api_benchmark_run(
    State(state): State<ServerState>,
    Json(body): Json<BenchRunRequest>,
) -> impl IntoResponse {
    if state
        .benchmark_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "A benchmark run is already in progress" })),
        )
            .into_response();
    }
    let _run_guard = BenchmarkRunGuard(state.benchmark_running.clone());

    let profile = match body.profile.trim().to_ascii_lowercase().as_str() {
        "full" => "full",
        _ => "fast",
    };

    let res = run_benchmark_suite(&state.paths, profile, body.suite.as_deref()).await;

    match res {
        Ok(report) => {
            let latest_path = state.data_dir.join("latest_benchmark.json");
            if let Err(err) = save_benchmark_report(&report, &latest_path) {
                eprintln!("[triad-gate] failed saving latest benchmark: {err}");
            }
            *state.latest_benchmark.write().await = Some(report.clone());
            (
                StatusCode::OK,
                Json(json!({ "available": true, "running": false, "report": report })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn api_custodian_incidents(State(state): State<ServerState>) -> impl IntoResponse {
    match run_custodian_native_incidents(&state.paths).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}
