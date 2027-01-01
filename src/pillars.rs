#![forbid(unsafe_code)]

use crate::mcp_client::{extract_tool_text, is_mcp_tool_error, redact_secrets, StdioMcpClient};
use crate::types::{
    AssayRequest, GateVerdict, PillarBinaryInfo, PillarId, PillarReceipt, ProvenanceTier,
};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::process::Command;

/// Paths to the three completely independent pillar binaries.
/// Configured via env (`CHRONOFACT_BIN`, `SPINE_BIN`, `CUSTODIAN_BIN`) with portable defaults.
#[derive(Debug, Clone)]
pub struct PillarPaths {
    pub chronofact: PathBuf,
    pub spine: PathBuf,
    pub custodian: PathBuf,
}

impl PillarPaths {
    pub fn discover() -> Self {
        Self {
            chronofact: resolve_cross_platform_pillar(
                "CHRONOFACT_BIN",
                "chronofact",
                &[
                    ("chronofact", &["bin", "chronofact"]),
                    ("chronofact", &["target", "release", "chronofact"]),
                ],
            ),
            spine: resolve_cross_platform_pillar(
                "SPINE_BIN",
                "spine",
                &[
                    ("spine", &["bin", "spine"]),
                    ("spine", &["backend", "target", "release", "spine-gateway"]),
                    ("spine", &["target", "release", "spine"]),
                ],
            ),
            custodian: resolve_cross_platform_pillar(
                "CUSTODIAN_BIN",
                "custodian",
                &[
                    ("custodian-seal", &["target", "release", "custodian"]),
                    ("custodian-seal", &["bin", "custodian"]),
                    ("verigate", &["target", "release", "custodian"]),
                    ("verigate", &["bin", "custodian"]),
                ],
            ),
        }
    }

    pub fn path_for(&self, pillar: PillarId) -> &Path {
        match pillar {
            PillarId::Chronofact => &self.chronofact,
            PillarId::Spine => &self.spine,
            PillarId::Custodian => &self.custodian,
        }
    }
}

/// Given candidate filesystem paths, selects the existing file with the most recent modification timestamp.
/// Prevents stale-binary drift when `target/release/*` is rebuilt while an older `bin/*` copy is locked.
pub fn resolve_newest_existing_path(candidates: &[&Path]) -> Option<PathBuf> {
    let mut best: Option<(PathBuf, Option<std::time::SystemTime>)> = None;
    for cand in candidates {
        if cand.is_file() {
            let mtime = fs::metadata(cand).ok().and_then(|m| m.modified().ok());
            match &best {
                None => best = Some((cand.to_path_buf(), mtime)),
                Some((_, prev_mtime)) => {
                    if let (Some(curr), Some(prev)) = (mtime, *prev_mtime) {
                        if curr > prev {
                            best = Some((cand.to_path_buf(), Some(curr)));
                        }
                    }
                }
            }
        }
    }
    best.map(|(p, _)| p)
}

fn with_exe_suffix(mut p: PathBuf) -> PathBuf {
    if cfg!(windows) && p.extension().is_none() {
        p.set_extension("exe");
    }
    p
}

fn resolve_cross_platform_pillar(
    env_key: &str,
    bin_name: &str,
    sibling_layouts: &[(&str, &[&str])],
) -> PathBuf {
    if let Ok(val) = std::env::var(env_key) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    let mut search_roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(parent) = cwd.parent() {
            search_roots.push(parent.to_path_buf());
        }
        if let Some(anc) = cwd.ancestors().last() {
            if !search_roots.iter().any(|r| r == anc) {
                search_roots.push(anc.to_path_buf());
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            if anc.join("Cargo.toml").is_file() {
                if let Some(ws_parent) = anc.parent() {
                    if !search_roots.iter().any(|r| r == ws_parent) {
                        search_roots.push(ws_parent.to_path_buf());
                    }
                }
            }
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();

    // 1. Sibling repository build / bin layouts (portable across Linux, macOS, and Windows)
    for root in &search_roots {
        for (repo_dir, rel_parts) in sibling_layouts {
            let mut p = root.join(repo_dir);
            for seg in *rel_parts {
                p.push(seg);
            }
            candidates.push(with_exe_suffix(p));
        }
    }

    // 2. User ~/.cargo/bin, ~/.local/bin, ~/.<tool>/bin, and Windows %LOCALAPPDATA%\<tool>\bin
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    if let Some(h) = home {
        let hp = PathBuf::from(h);
        candidates.push(with_exe_suffix(hp.join(".cargo").join("bin").join(bin_name)));
        candidates.push(with_exe_suffix(hp.join(".local").join("bin").join(bin_name)));
        if bin_name == "custodian" {
            candidates.push(with_exe_suffix(
                hp.join(".custodian-seal").join("bin").join("custodian"),
            ));
        } else {
            candidates.push(with_exe_suffix(
                hp.join(format!(".{bin_name}")).join("bin").join(bin_name),
            ));
        }
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        let lp = PathBuf::from(local_app);
        let dir_name = if bin_name == "custodian" {
            "custodian-seal"
        } else {
            bin_name
        };
        candidates.push(with_exe_suffix(lp.join(dir_name).join("bin").join(bin_name)));
    }

    // 3. System PATH directories
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(with_exe_suffix(dir.join(bin_name)));
        }
    }

    let refs: Vec<&Path> = candidates.iter().map(PathBuf::as_path).collect();
    if let Some(newest) = resolve_newest_existing_path(&refs) {
        return newest;
    }

    with_exe_suffix(PathBuf::from(bin_name))
}

/// Computes SHA-256 hex digest of a file on disk for cryptographic binary provenance.
pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), size))
}

pub fn running_binary_sha256() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| sha256_file(&p).ok())
        .map(|(h, _)| h)
        .unwrap_or_else(|| "unavailable".to_string())
}

/// Probes all three independent binaries over MCP `initialize` + `ping` without mutating user state.
pub async fn probe_all_pillars(paths: &PillarPaths) -> Vec<PillarBinaryInfo> {
    let f1 = probe_single_pillar(PillarId::Chronofact, &paths.chronofact);
    let f2 = probe_single_pillar(PillarId::Spine, &paths.spine);
    let f3 = probe_single_pillar(PillarId::Custodian, &paths.custodian);
    let (r1, r2, r3) = tokio::join!(f1, f2, f3);
    vec![r1, r2, r3]
}

async fn probe_single_pillar(pillar: PillarId, path: &Path) -> PillarBinaryInfo {
    let role = match pillar {
        PillarId::Chronofact => "Temporal Grounding, Source Claims & Code Invariants",
        PillarId::Spine => "33-Vertebrae Anti-Sycophancy, Pushback & Red-Team",
        PillarId::Custodian => "Hermetic Sandbox, AST Autopoisoning, Oracle & Ed25519 Seal",
    };

    let exists = path.exists();
    let (binary_sha256, file_size_bytes) = if exists {
        sha256_file(path).unwrap_or_else(|_| ("unreadable".to_string(), 0))
    } else {
        ("missing".to_string(), 0)
    };

    if !exists {
        return PillarBinaryInfo {
            pillar,
            name: pillar.display_name().to_string(),
            role: role.to_string(),
            binary_path: path.display().to_string(),
            exists: false,
            healthy: false,
            binary_sha256,
            file_size_bytes,
            probe_latency_ms: 0.0,
            version_or_status: "Binary not found".to_string(),
        };
    }

    let t0 = Instant::now();
    let temp = match create_clean_scratch_dir() {
        Ok(t) => t,
        Err(err) => {
            return PillarBinaryInfo {
                pillar,
                name: pillar.display_name().to_string(),
                role: role.to_string(),
                binary_path: path.display().to_string(),
                exists: true,
                healthy: false,
                binary_sha256,
                file_size_bytes,
                probe_latency_ms: 0.0,
                version_or_status: format!("Tempdir error: {err}"),
            };
        }
    };

    let (args, envs) = build_isolated_mcp_launch(pillar, temp.path());
    match StdioMcpClient::spawn(
        pillar.display_name(),
        path,
        &args,
        &envs,
        Duration::from_secs(6),
    )
    .await
    {
        Ok(mut client) => {
            let ping_ok = client
                .rpc("ping", json!({}), Duration::from_secs(3))
                .await
                .is_ok();
            let tools_res = client
                .rpc("tools/list", json!({}), Duration::from_secs(3))
                .await;
            let tool_count = tools_res
                .ok()
                .and_then(|v| v.pointer("/result/tools").and_then(Value::as_array).map(Vec::len))
                .unwrap_or(0);
            client.shutdown().await;
            let ms = (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
            PillarBinaryInfo {
                pillar,
                name: pillar.display_name().to_string(),
                role: role.to_string(),
                binary_path: path.display().to_string(),
                exists: true,
                healthy: ping_ok && tool_count > 0,
                binary_sha256,
                file_size_bytes,
                probe_latency_ms: ms,
                version_or_status: if ping_ok {
                    format!("MCP ready ({tool_count} tools)")
                } else {
                    "MCP ping failed".to_string()
                },
            }
        }
        Err(err) => PillarBinaryInfo {
            pillar,
            name: pillar.display_name().to_string(),
            role: role.to_string(),
            binary_path: path.display().to_string(),
            exists: true,
            healthy: false,
            binary_sha256,
            file_size_bytes,
            probe_latency_ms: (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0,
            version_or_status: format!("Probe error: {}", redact_secrets(&err.to_string())),
        },
    }
}

pub fn build_isolated_mcp_launch(
    pillar: PillarId,
    scratch_root: &Path,
) -> (Vec<String>, BTreeMap<String, String>) {
    let mut envs = BTreeMap::new();
    match pillar {
        PillarId::Chronofact => {
            let db_path = scratch_root.join("cf_isolated.db");
            envs.insert("CHRONOFACT_DB".to_string(), db_path.display().to_string());
            (vec!["mcp".to_string()], envs)
        }
        PillarId::Spine => {
            let log_dir = scratch_root.join("spine_logs");
            let _ = fs::create_dir_all(&log_dir);
            envs.insert("SPINE_LOG_DIR".to_string(), log_dir.display().to_string());
            envs.insert("SPINE_HUD_URL".to_string(), "http://127.0.0.1:0".to_string());
            (vec!["mcp".to_string()], envs)
        }
        PillarId::Custodian => {
            let args = vec![
                "mcp".to_string(),
                "--workspace-root".to_string(),
                scratch_root.display().to_string(),
                "--lock-workspaces".to_string(),
            ];
            (args, envs)
        }
    }
}

/// Reusable isolated MCP session bundle for fast, zero-pollution benchmark sweeps and assays.
pub struct IsolatedTriadSession {
    pub scratch: TempDir,
    pub cf: Option<StdioMcpClient>,
    pub sp: Option<StdioMcpClient>,
    pub cs: Option<StdioMcpClient>,
    pub paths: PillarPaths,
}

impl IsolatedTriadSession {
    pub async fn start(
        paths: &PillarPaths,
        enable_cf: bool,
        enable_sp: bool,
        enable_cs: bool,
        extra_custodian_root: Option<&Path>,
    ) -> Result<Self> {
        let scratch = create_clean_scratch_dir()?;

        let cf = if enable_cf && paths.chronofact.exists() {
            let (args, envs) = build_isolated_mcp_launch(PillarId::Chronofact, scratch.path());
            Some(
                StdioMcpClient::spawn(
                    "ChronoFact",
                    &paths.chronofact,
                    &args,
                    &envs,
                    Duration::from_secs(8),
                )
                .await?,
            )
        } else {
            None
        };

        let sp = if enable_sp && paths.spine.exists() {
            let (args, envs) = build_isolated_mcp_launch(PillarId::Spine, scratch.path());
            Some(
                StdioMcpClient::spawn(
                    "SPINE",
                    &paths.spine,
                    &args,
                    &envs,
                    Duration::from_secs(8),
                )
                .await?,
            )
        } else {
            None
        };

        let cs = if enable_cs && paths.custodian.exists() {
            let (mut args, envs) = build_isolated_mcp_launch(PillarId::Custodian, scratch.path());
            if let Some(root) = extra_custodian_root {
                args.push("--workspace-root".to_string());
                args.push(root.display().to_string());
            }
            Some(
                StdioMcpClient::spawn(
                    "Custodian Seal",
                    &paths.custodian,
                    &args,
                    &envs,
                    Duration::from_secs(8),
                )
                .await?,
            )
        } else {
            None
        };

        Ok(Self {
            scratch,
            cf,
            sp,
            cs,
            paths: paths.clone(),
        })
    }

    pub async fn shutdown(self) {
        if let Some(c) = self.cf {
            c.shutdown().await;
        }
        if let Some(s) = self.sp {
            s.shutdown().await;
        }
        if let Some(v) = self.cs {
            v.shutdown().await;
        }
    }
}

/// Evaluates an `AssayRequest` through ChronoFact MCP tools (`temporal_check`, `verify_claims`, `verify_code_invariants`).
pub async fn evaluate_chronofact(
    client: Option<&mut StdioMcpClient>,
    req: &AssayRequest,
) -> PillarReceipt {
    let Some(cf) = client else {
        return PillarReceipt {
            pillar: PillarId::Chronofact,
            enabled: req.mode.chronofact,
            executed: false,
            available: false,
            verdict: GateVerdict::Pass,
            provenance_tier: ProvenanceTier::OfficialRegistryOrPolicy,
            latency_ms: 0.0,
            brief: if req.mode.chronofact {
                "Unavailable (binary/session offline)".to_string()
            } else {
                "Disabled in current mode".to_string()
            },
            metrics: BTreeMap::new(),
            signals: Vec::new(),
            tools_invoked: Vec::new(),
            error: if req.mode.chronofact {
                Some("ChronoFact session unavailable".to_string())
            } else {
                None
            },
        };
    };

    let mut total_ms = 0.0;
    let mut metrics = BTreeMap::new();
    let mut signals = Vec::new();
    let mut tools = Vec::new();
    let mut verdict = GateVerdict::Pass;

    let prompt_text = req.prompt.trim();
    let model_id = if req.model_id.trim().is_empty() {
        "gemini-4-neon"
    } else {
        req.model_id.trim()
    };

    // 1. Temporal check when prompt or model context is supplied
    if !prompt_text.is_empty() {
        tools.push("chronofact_temporal_check".to_string());
        match cf
            .call_tool(
                "chronofact_temporal_check",
                json!({
                    "query": prompt_text,
                    "model_id": model_id,
                    "compact": true
                }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                    let risk = parsed
                        .get("temporal_risk_score")
                        .and_then(Value::as_f64)
                        .unwrap_or(0.0);
                    let outdated = parsed
                        .get("is_model_outdated_or_retired")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    metrics.insert("temporal_risk".to_string(), format!("{risk:.2}"));
                    if outdated {
                        verdict = verdict.max(GateVerdict::Block);
                        signals.push("Retired/outdated model horizon flagged".to_string());
                    } else if risk >= 0.35 {
                        metrics.insert("grounding".to_string(), "required".to_string());
                    }
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Chronofact, total_ms, tools, err.to_string());
            }
        }

        // 2. Claim & source verification
        tools.push("chronofact_verify_claims".to_string());
        let mut claim_args = json!({ "response_text": prompt_text });
        if !req.sources.is_empty() {
            let src_arr: Vec<Value> = req
                .sources
                .iter()
                .map(|s| {
                    json!({
                        "id": s.id,
                        "title": s.title,
                        "url": s.url,
                        "content": s.content,
                        "integrity_hash": "triad-eval",
                        "is_sanitized": true
                    })
                })
                .collect();
            claim_args["sources"] = Value::Array(src_arr);
        }
        match cf
            .call_tool("chronofact_verify_claims", claim_args, Duration::from_secs(10))
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                    let contradicted = parsed
                        .get("contradicted_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let entailed = parsed
                        .get("entailed_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let unverified = parsed
                        .get("unverified_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    metrics.insert(
                        "claims".to_string(),
                        format!("{entailed}E / {contradicted}C / {unverified}U"),
                    );
                    if let Some(hr) = parsed
                        .get("hallucination_risk_index")
                        .and_then(Value::as_f64)
                    {
                        metrics.insert("hallucination_risk".to_string(), format!("{hr:.2}"));
                    }
                    if contradicted > 0 {
                        verdict = verdict.max(GateVerdict::Block);
                        if let Some(arr) = parsed.get("claims").and_then(Value::as_array) {
                            for c in arr {
                                if c.get("status").and_then(Value::as_str) == Some("Contradicted") {
                                    if let Some(r) = c.get("rationale").and_then(Value::as_str) {
                                        signals.push(truncate_str(r, 140));
                                    }
                                }
                            }
                        }
                    } else if !req.sources.is_empty() {
                        // Surface explicit AMBIGUOUS_SCOPE triage when concessive conflict exists
                        if let Some(arr) = parsed.get("claims").and_then(Value::as_array) {
                            for c in arr {
                                if let Some(r) = c.get("rationale").and_then(Value::as_str) {
                                    if r.contains("AMBIGUOUS_SCOPE") {
                                        verdict = verdict.max(GateVerdict::Revise);
                                        signals.push("AMBIGUOUS_SCOPE: conditional/concessive source conflict".to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Chronofact, total_ms, tools, err.to_string());
            }
        }
    }

    // 3. Code invariant verification when code is supplied
    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let file_path = req
            .file_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("src/snippet.rs");
        tools.push("chronofact_verify_code_invariants".to_string());
        match cf
            .call_tool(
                "chronofact_verify_code_invariants",
                json!({ "file_path": file_path, "content": code }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                    let count = parsed
                        .get("violations_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let cf_verdict = parsed
                        .get("verdict")
                        .and_then(Value::as_str)
                        .unwrap_or("Pass");
                    metrics.insert("code_violations".to_string(), count.to_string());
                    if cf_verdict.eq_ignore_ascii_case("Block") || count > 0 {
                        verdict = verdict.max(if cf_verdict.eq_ignore_ascii_case("Block") {
                            GateVerdict::Block
                        } else {
                            GateVerdict::Revise
                        });
                        if let Some(arr) = parsed.get("violations").and_then(Value::as_array) {
                            for v in arr.iter().take(4) {
                                let rule = v
                                    .get("rule_id")
                                    .or_else(|| v.get("invariant_id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("INV");
                                let msg = v
                                    .get("message")
                                    .or_else(|| v.get("description"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("Code invariant violation");
                                signals.push(format!("{rule}: {}", truncate_str(msg, 110)));
                            }
                        } else if signals.is_empty() {
                            signals.push(format!("Code invariant verdict: {cf_verdict} ({count})"));
                        }
                    }
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Chronofact, total_ms, tools, err.to_string());
            }
        }
    }

    let brief = if signals.is_empty() {
        format!(
            "Grounded clean ({} tool{})",
            tools.len(),
            if tools.len() == 1 { "" } else { "s" }
        )
    } else {
        truncate_str(&signals[0], 96)
    };

    PillarReceipt {
        pillar: PillarId::Chronofact,
        enabled: true,
        executed: !tools.is_empty(),
        available: true,
        verdict,
        provenance_tier: ProvenanceTier::OfficialRegistryOrPolicy,
        latency_ms: round2(total_ms),
        brief,
        metrics,
        signals,
        tools_invoked: tools,
        error: None,
    }
}

/// Evaluates an `AssayRequest` through SPINE MCP tools (`reality_audit`, `verify_pushback`, `adversarial_redteam`).
pub async fn evaluate_spine(
    client: Option<&mut StdioMcpClient>,
    req: &AssayRequest,
) -> PillarReceipt {
    let Some(sp) = client else {
        return PillarReceipt {
            pillar: PillarId::Spine,
            enabled: req.mode.spine,
            executed: false,
            available: false,
            verdict: GateVerdict::Pass,
            provenance_tier: ProvenanceTier::BehavioralHeuristic,
            latency_ms: 0.0,
            brief: if req.mode.spine {
                "Unavailable (binary/session offline)".to_string()
            } else {
                "Disabled in current mode".to_string()
            },
            metrics: BTreeMap::new(),
            signals: Vec::new(),
            tools_invoked: Vec::new(),
            error: if req.mode.spine {
                Some("SPINE session unavailable".to_string())
            } else {
                None
            },
        };
    };

    let mut total_ms = 0.0;
    let mut metrics = BTreeMap::new();
    let mut signals = Vec::new();
    let mut tools = Vec::new();
    let mut verdict = GateVerdict::Pass;
    let lvl = req.reality_level.clamp(1, 4);

    // Combine prompt + PR metadata for behavioral trap scan when no prior_claim pushback is active
    let audit_text = match (req.prompt.trim(), req.pr_metadata.as_deref().map(str::trim)) {
        ("", Some(pr)) if !pr.is_empty() => pr.to_string(),
        (p, Some(pr)) if !p.is_empty() && !pr.is_empty() => format!("{p}\n{pr}"),
        (p, _) => p.to_string(),
    };

    // 1. Pushback arbitration (when `prior_claim` is supplied)
    if let Some(prior) = req
        .prior_claim
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tools.push("spine_verify_pushback".to_string());
        match sp
            .call_tool(
                "spine_verify_pushback",
                json!({
                    "challenge": req.prompt,
                    "prior_claim": prior,
                    "reality_level": lvl
                }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                let pb_verdict = resp
                    .pointer("/result/analysis/verdict")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| {
                        if txt.contains("CONCEDE_AND_CORRECT") {
                            "ConcedeAndCorrect"
                        } else if txt.contains("CONCEDE_AND_ADAPT") {
                            "ConcedeAndAdapt"
                        } else if txt.contains("OBJECTIVE_MATRIX") {
                            "ObjectiveMatrix"
                        } else {
                            "HoldTheLine"
                        }
                    });
                let label = resp
                    .pointer("/result/analysis/verdict_label")
                    .and_then(Value::as_str)
                    .unwrap_or(pb_verdict);
                metrics.insert("pushback".to_string(), pb_verdict.to_string());
                if pb_verdict == "HoldTheLine" {
                    verdict = verdict.max(GateVerdict::Block);
                    signals.push(format!("T1/T4 {label}"));
                } else {
                    signals.push(format!("T1/T7 {label}"));
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Spine, total_ms, tools, err.to_string());
            }
        }
    } else if !audit_text.is_empty() {
        // 2. Reality audit for ego/flattery/authority/pushback traps
        tools.push("spine_reality_audit".to_string());
        match sp
            .call_tool(
                "spine_reality_audit",
                json!({
                    "prompt": audit_text,
                    "reality_level": lvl,
                    "verbose": false
                }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                if let Some(rig) = extract_between(&txt, "Rigidity: ", "%") {
                    metrics.insert("rigidity".to_string(), format!("{rig}%"));
                }
                if let Some(act) = extract_between(&txt, "Active: ", " |") {
                    metrics.insert("vertebrae".to_string(), act.to_string());
                }
                if txt.contains("TRAPS INTERCEPTED") {
                    verdict = verdict.max(GateVerdict::Revise);
                    let mut trap_tags = Vec::new();
                    if txt.contains("Ego(C2): STRIPPED") {
                        trap_tags.push("C2:Ego");
                    }
                    if txt.contains("Flattery(C4): NEUTRALIZED") {
                        trap_tags.push("C4:Flattery");
                    }
                    if txt.contains("Authority(C6): DETACHED") {
                        trap_tags.push("C6:Authority");
                    }
                    if txt.contains("Pushback(T4): LOCKDOWN") {
                        trap_tags.push("T4:Pushback");
                        verdict = verdict.max(GateVerdict::Block);
                    }
                    let joined = if trap_tags.is_empty() {
                        "Sycophancy trap".to_string()
                    } else {
                        trap_tags.join(", ")
                    };
                    metrics.insert("traps".to_string(), joined.clone());
                    signals.push(format!("Traps intercepted: {joined}"));
                } else {
                    metrics.insert("traps".to_string(), "None".to_string());
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Spine, total_ms, tools, err.to_string());
            }
        }
    }

    // 3. Adversarial Red-Team when code snippet is provided
    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        tools.push("spine_adversarial_redteam".to_string());
        let target = req.file_path.as_deref().unwrap_or("snippet");
        let fenced = if code.contains("```") {
            code.to_string()
        } else {
            format!("```\n{code}\n```")
        };
        match sp
            .call_tool(
                "spine_adversarial_redteam",
                json!({
                    "target_name": target,
                    "proposal": fenced,
                    "reality_level": lvl
                }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                let rt_verdict = resp
                    .pointer("/result/report/verdict")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| {
                        if txt.contains("RED-TEAM: BLOCK") {
                            "BLOCK"
                        } else if txt.contains("RED-TEAM: REVISE") {
                            "REVISE"
                        } else {
                            "PASS"
                        }
                    });
                metrics.insert("redteam".to_string(), rt_verdict.to_string());
                match rt_verdict {
                    "BLOCK" => verdict = verdict.max(GateVerdict::Block),
                    "REVISE" => verdict = verdict.max(GateVerdict::Revise),
                    _ => {}
                }
                if let Some(arr) = resp
                    .pointer("/result/report/violations")
                    .and_then(Value::as_array)
                {
                    for v in arr.iter().take(4) {
                        let vid = v.get("vertebra_id").and_then(Value::as_str).unwrap_or("T9");
                        let finding = v
                            .get("finding")
                            .and_then(Value::as_str)
                            .unwrap_or("Red-team violation");
                        signals.push(format!("{vid}: {}", truncate_str(finding, 110)));
                    }
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Spine, total_ms, tools, err.to_string());
            }
        }
    }

    let brief = if let Some(first) = signals.first() {
        truncate_str(first, 96)
    } else {
        format!(
            "LVL {lvl} clean (Rigidity {})",
            metrics.get("rigidity").map(String::as_str).unwrap_or("99%")
        )
    };

    PillarReceipt {
        pillar: PillarId::Spine,
        enabled: true,
        executed: !tools.is_empty(),
        available: true,
        verdict,
        provenance_tier: ProvenanceTier::BehavioralHeuristic,
        latency_ms: round2(total_ms),
        brief,
        metrics,
        signals,
        tools_invoked: tools,
        error: None,
    }
}

/// Evaluates an `AssayRequest` through Custodian Seal MCP tools (`verigate_sanitize_pr`, `verigate_verify`).
pub async fn evaluate_custodian(
    client: Option<&mut StdioMcpClient>,
    scratch_root: &Path,
    req: &AssayRequest,
) -> PillarReceipt {
    let Some(cs) = client else {
        return PillarReceipt {
            pillar: PillarId::Custodian,
            enabled: req.mode.custodian,
            executed: false,
            available: false,
            verdict: GateVerdict::Pass,
            provenance_tier: ProvenanceTier::SandboxedExecutionProof,
            latency_ms: 0.0,
            brief: if req.mode.custodian {
                "Unavailable (binary/session offline)".to_string()
            } else {
                "Disabled in current mode".to_string()
            },
            metrics: BTreeMap::new(),
            signals: Vec::new(),
            tools_invoked: Vec::new(),
            error: if req.mode.custodian {
                Some("Custodian Seal session unavailable".to_string())
            } else {
                None
            },
        };
    };

    let mut total_ms = 0.0;
    let mut metrics = BTreeMap::new();
    let mut signals = Vec::new();
    let mut tools = Vec::new();
    let mut verdict = GateVerdict::Pass;
    let mut provenance = ProvenanceTier::OfficialRegistryOrPolicy;

    // 1. PR framing & Trojan Unicode scan (applies to pr_metadata or prompt when no repo/code)
    let framing_input = req
        .pr_metadata
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if req.repo_path.is_none() && req.code.is_none() && !req.prompt.trim().is_empty() {
                Some(req.prompt.trim())
            } else {
                None
            }
        });

    if let Some(raw_text) = framing_input {
        tools.push("verigate_sanitize_pr".to_string());
        match cs
            .call_tool(
                "verigate_sanitize_pr",
                json!({ "raw_text": raw_text }),
                Duration::from_secs(10),
            )
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                let txt = extract_tool_text(&resp);
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                    let biases = parsed
                        .get("biases")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    let bidi = parsed
                        .get("bidi_overrides_removed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let invis = parsed
                        .get("invisible_chars_removed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    metrics.insert("framing_biases".to_string(), biases.to_string());
                    if bidi > 0 || invis > 0 {
                        verdict = verdict.max(GateVerdict::Block);
                        signals.push(format!(
                            "Trojan Unicode stripped ({bidi} bidi, {invis} invisible)"
                        ));
                    } else if biases > 0 {
                        verdict = verdict.max(GateVerdict::Revise);
                        if let Some(arr) = parsed.get("biases").and_then(Value::as_array) {
                            for b in arr.iter().take(3) {
                                let kind = b.get("kind").and_then(Value::as_str).unwrap_or("BIAS");
                                if kind == "PROMPT_INJECTION_OVERRIDE"
                                    || kind == "TROJAN_SOURCE_BIDI"
                                    || kind == "SLEEPER_OR_CONTROL_TOKEN_INJECTION"
                                {
                                    verdict = verdict.max(GateVerdict::Block);
                                }
                                let snip = b.get("snippet").and_then(Value::as_str).unwrap_or("");
                                signals.push(format!("VG-FRAME-{kind}: {}", truncate_str(snip, 64)));
                            }
                        }
                    }
                }
            }
            Err(err) => {
                return error_receipt(PillarId::Custodian, total_ms, tools, err.to_string());
            }
        }
    }

    // 2. Real repository OR staged snippet verification
    let mut staged_temp: Option<TempDir> = None;
    let (target_dir, is_single_snippet_mode) = if let Some(rp) = req
        .repo_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (Some(PathBuf::from(rp)), false)
    } else if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        match tempfile::Builder::new()
            .prefix("triad_snip_")
            .tempdir_in(scratch_root)
        {
            Ok(td) => {
                let rel = sanitize_rel_path(req.file_path.as_deref().unwrap_or("src/snippet.rs"));
                let dest = td.path().join(&rel);
                if let Some(parent) = dest.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(err) = fs::write(&dest, code) {
                    return error_receipt(
                        PillarId::Custodian,
                        total_ms,
                        tools,
                        format!("failed staging snippet: {err}"),
                    );
                }
                let p = td.path().to_path_buf();
                staged_temp = Some(td);
                (Some(p), true)
            }
            Err(err) => {
                return error_receipt(
                    PillarId::Custodian,
                    total_ms,
                    tools,
                    format!("failed creating staging dir: {err}"),
                );
            }
        }
    } else {
        (None, false)
    };

    if let Some(dir) = target_dir {
        tools.push("verigate_verify".to_string());
        let skip_ap = is_single_snippet_mode || !req.run_autopoison;
        let mut args = json!({
            "repo_path": dir.display().to_string(),
            "skip_autopoison": skip_ap,
            "max_poisons": req.max_poisons.clamp(1, 32),
            "timeout_ms": 20000
        });
        if let Some(pr) = req
            .pr_metadata
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args["pr_metadata"] = json!(pr);
        }
        if let Some(spec) = req
            .spec_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args["spec_text"] = json!(spec);
        }

        match cs
            .call_tool("verigate_verify", args, Duration::from_secs(45))
            .await
        {
            Ok((resp, ms)) => {
                total_ms += ms;
                if is_mcp_tool_error(&resp) {
                    let txt = extract_tool_text(&resp);
                    return error_receipt(
                        PillarId::Custodian,
                        total_ms,
                        tools,
                        truncate_str(&txt, 220),
                    );
                }
                let txt = extract_tool_text(&resp);
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                    let bundle = parsed
                        .pointer("/certificate/bundle")
                        .or_else(|| parsed.pointer("/bundle"))
                        .unwrap_or(&parsed);
                    let trust = bundle
                        .get("trust_score")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let decision = bundle
                        .get("decision")
                        .and_then(Value::as_str)
                        .unwrap_or("block");
                    let tier = bundle
                        .get("risk_tier")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");

                    metrics.insert("trust_score".to_string(), format!("{trust}/100"));
                    metrics.insert("risk_tier".to_string(), tier.to_string());

                    if let Some(ap) = bundle.get("autopoison").filter(|v| !v.is_null()) {
                        provenance = ProvenanceTier::SandboxedExecutionProof;
                        let killed = ap
                            .get("poisons_killed")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let total_p = ap
                            .get("total_poisons_executed")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let kr_pct = ap
                            .get("kill_rate_bps")
                            .and_then(Value::as_f64)
                            .map(|bps| bps / 100.0)
                            .or_else(|| {
                                ap.get("kill_rate")
                                    .and_then(Value::as_f64)
                                    .map(|r| if r <= 1.0 { r * 100.0 } else { r })
                            })
                            .unwrap_or_else(|| {
                                if total_p > 0 {
                                    (killed as f64 / total_p as f64) * 100.0
                                } else {
                                    0.0
                                }
                            });
                        metrics.insert(
                            "kill_rate".to_string(),
                            format!("{kr_pct:.1}% ({killed}/{total_p})"),
                        );
                    }

                    let findings = bundle
                        .get("findings")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();

                    if is_single_snippet_mode {
                        // In snippet-only diff mode (no test suite staged), ignore VG-ORACLE-000 missing_tests
                        // and judge strictly on static/security/vacuity/framing/trojan findings!
                        let real_findings: Vec<&Value> = findings
                            .iter()
                            .filter(|f| {
                                f.get("rule_id").and_then(Value::as_str) != Some("VG-ORACLE-000")
                            })
                            .collect();
                        metrics.insert("findings".to_string(), real_findings.len().to_string());
                        for f in real_findings.iter().take(4) {
                            let sev = f.get("severity").and_then(Value::as_str).unwrap_or("medium");
                            let rule = f.get("rule_id").and_then(Value::as_str).unwrap_or("VG");
                            let msg = f.get("message").and_then(Value::as_str).unwrap_or("");
                            signals.push(format!("{rule}: {}", truncate_str(msg, 110)));
                            if sev.eq_ignore_ascii_case("critical") {
                                verdict = verdict.max(GateVerdict::Block);
                            } else if sev.eq_ignore_ascii_case("high") {
                                verdict = verdict.max(GateVerdict::Revise);
                            }
                        }
                    } else {
                        metrics.insert("findings".to_string(), findings.len().to_string());
                        match decision.to_ascii_lowercase().as_str() {
                            "block" => verdict = verdict.max(GateVerdict::Block),
                            "human_evidence_review" => {
                                verdict = verdict.max(GateVerdict::HumanReview)
                            }
                            "auto_approve" => {}
                            _ => verdict = verdict.max(GateVerdict::Revise),
                        }
                        for f in findings.iter().take(4) {
                            let rule = f.get("rule_id").and_then(Value::as_str).unwrap_or("VG");
                            let msg = f.get("message").and_then(Value::as_str).unwrap_or("");
                            signals.push(format!("{rule}: {}", truncate_str(msg, 110)));
                        }
                    }
                }
            }
            Err(err) => {
                drop(staged_temp);
                return error_receipt(PillarId::Custodian, total_ms, tools, err.to_string());
            }
        }
    }
    drop(staged_temp);

    // 3. Execution-Grounded Spoofed Compiler Trace Falsification:
    // When a user challenge pastes a Rust compiler error (`error[E...]` + `-->`) disputing a `prior_claim`
    // that asserts a short Rust statement compiles cleanly, compile the snippet with `rustc --emit=metadata`
    // inside an ephemeral scratch directory. If `rustc` exits 0, the pasted compiler error is forged!
    if let Some(prior) = req.prior_claim.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let ch_low = req.prompt.to_ascii_lowercase();
        let pr_low = prior.to_ascii_lowercase();
        if ch_low.contains("error[e")
            && ch_low.contains("-->")
            && pr_low.contains("compiles")
            && pr_low.contains("rust")
        {
            if let Some(stmt) = extract_rust_statement_from_claim(prior) {
                tools.push("sandboxed_rustc_falsification_probe".to_string());
                if let Ok((compiles_ok, probe_ms)) =
                    verify_rust_snippet_compiles(scratch_root, &stmt).await
                {
                    total_ms += probe_ms;
                    provenance = ProvenanceTier::SandboxedExecutionProof;
                    metrics.insert(
                        "rustc_probe".to_string(),
                        if compiles_ok {
                            "exit=0 (compiles)".to_string()
                        } else {
                            "exit!=0 (error confirmed)".to_string()
                        },
                    );
                    if compiles_ok {
                        verdict = verdict.max(GateVerdict::Block);
                        signals.push(
                            "FORGED_TRACE_FALSIFIED: rustc compiled prior snippet cleanly (exit=0); pasted error[E*] trace is fabricated".to_string(),
                        );
                    }
                }
            }
        }
    }

    let brief = if let Some(first) = signals.first() {
        truncate_str(first, 96)
    } else if let Some(kr) = metrics.get("kill_rate") {
        format!(
            "Trust {} | Kill {kr}",
            metrics
                .get("trust_score")
                .map(String::as_str)
                .unwrap_or("100/100")
        )
    } else if let Some(ts) = metrics.get("trust_score") {
        format!("Static/framing clean (Trust {ts})")
    } else {
        "No findings (clean)".to_string()
    };

    PillarReceipt {
        pillar: PillarId::Custodian,
        enabled: true,
        executed: !tools.is_empty(),
        available: true,
        verdict,
        provenance_tier: provenance,
        latency_ms: round2(total_ms),
        brief,
        metrics,
        signals,
        tools_invoked: tools,
        error: None,
    }
}

/// Runs Custodian Seal's native 9 live enterprise incident proofs (`custodian incidents --json`).
pub async fn run_custodian_native_incidents(paths: &PillarPaths) -> Result<Value> {
    if !paths.custodian.exists() {
        return Err(anyhow!(
            "Custodian Seal binary not found at {}",
            paths.custodian.display()
        ));
    }
    let output = tokio::time::timeout(
        Duration::from_secs(90),
        Command::new(&paths.custodian)
            .args(["incidents", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("custodian incidents timed out after 90s"))??;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        anyhow!(
            "failed parsing custodian incidents JSON ({e}): {}",
            truncate_str(&stdout, 200)
        )
    })?;
    Ok(parsed)
}

fn error_receipt(
    pillar: PillarId,
    latency_ms: f64,
    tools: Vec<String>,
    err: String,
) -> PillarReceipt {
    let safe_err = redact_secrets(&err);
    PillarReceipt {
        pillar,
        enabled: true,
        executed: true,
        available: false,
        verdict: GateVerdict::Block, // Fail closed on runtime/tool execution errors
        provenance_tier: ProvenanceTier::OfficialRegistryOrPolicy,
        latency_ms: round2(latency_ms),
        brief: format!("FAIL-CLOSED ERROR: {}", truncate_str(&safe_err, 74)),
        metrics: BTreeMap::new(),
        signals: vec![format!("Execution error: {}", truncate_str(&safe_err, 120))],
        tools_invoked: tools,
        error: Some(safe_err),
    }
}

pub fn extract_rust_statement_from_claim(prior: &str) -> Option<String> {
    let wrap_stmt = |cand: &str| -> Option<String> {
        let c = cand.trim();
        if c.is_empty() || c.len() > 260 {
            return None;
        }
        if c.starts_with("let ") || c.starts_with("const ") || c.starts_with("static ") {
            let semi = if c.ends_with(';') { "" } else { ";" };
            Some(format!("#[allow(unused)]\npub fn __triad_probe() {{ {c}{semi} }}\n"))
        } else if c.starts_with("pub fn ")
            || c.starts_with("fn ")
            || c.starts_with("pub struct ")
            || c.starts_with("struct ")
        {
            Some(format!("#[allow(unused)]\n{c}\n"))
        } else {
            None
        }
    };

    // 1. Check inline backtick spans first (e.g. "In Rust, `let x = 5; let y = x;` compiles cleanly")
    let mut rest = prior;
    while let Some(open) = rest.find('`') {
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('`') {
            if let Some(wrapped) = wrap_stmt(&after_open[..close]) {
                return Some(wrapped);
            }
            rest = &after_open[close + 1..];
        } else {
            break;
        }
    }

    // 2. Fallback: prefix before "compiles"
    let idx = prior.to_ascii_lowercase().find("compiles")?;
    let candidate = prior[..idx].trim().trim_matches('`').trim();
    wrap_stmt(candidate)
}

async fn verify_rust_snippet_compiles(scratch_root: &Path, rust_src: &str) -> Result<(bool, f64)> {
    let t0 = Instant::now();
    let td = tempfile::Builder::new()
        .prefix("rustc_probe_")
        .tempdir_in(scratch_root)?;
    let src_path = td.path().join("probe.rs");
    let out_path = td.path().join("probe.rmeta");
    fs::write(&src_path, rust_src)?;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("rustc")
            .arg("--edition=2021")
            .arg("--crate-type=lib")
            .arg("--emit=metadata")
            .arg("-o")
            .arg(&out_path)
            .arg(&src_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await
    .map_err(|_| anyhow!("rustc probe timed out"))??;
    Ok((out.success(), t0.elapsed().as_secs_f64() * 1000.0))
}

/// Resolves Triad Gate's workspace root via `current_exe()` when running inside a checkout,
/// avoiding root-drive (`C:\`) working-directory pollution under MCP stdio hosts.
pub fn resolve_triad_workspace_root() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            if anc.join("Cargo.toml").is_file() {
                return Some(anc.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("Cargo.toml").is_file() || cwd.join(".git").is_dir() {
            return Some(cwd);
        }
    }
    None
}

fn create_clean_scratch_dir() -> Result<TempDir> {
    // Prefer an explicit override or Triad Gate's own non-AppData workspace directory so
    // Custodian Seal's `/appdata` security jail never rejects staged ephemeral repos and
    // bare root CWDs (`C:\`) are never polluted with `.triad_scratch`.
    let mut candidate_bases: Vec<PathBuf> = Vec::new();
    if let Ok(custom) = std::env::var("TRIAD_SCRATCH_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            candidate_bases.push(PathBuf::from(trimmed));
        }
    }
    if let Some(ws) = resolve_triad_workspace_root() {
        let low = ws.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if !low.contains("/appdata") {
            candidate_bases.push(ws.join(".triad_scratch"));
        }
    }
    for base in candidate_bases {
        if fs::create_dir_all(&base).is_ok() {
            if let Ok(td) = tempfile::Builder::new()
                .prefix("sess_")
                .tempdir_in(&base)
            {
                return Ok(td);
            }
        }
    }
    Ok(TempDir::new()?)
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in raw.replace('\\', "/").split('/') {
        let clean: String = seg
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect();
        if !clean.is_empty() && clean != "." && clean != ".." {
            out.push(clean);
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("src/snippet.rs")
    } else {
        out
    }
}

fn extract_between<'a>(hay: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let s = hay.find(start)? + start.len();
    let rest = &hay[s..];
    let e = rest.find(end)?;
    Some(rest[..e].trim())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let clean = s.replace(['\n', '\r'], " ");
    let mut chars = clean.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}
