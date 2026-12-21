#![forbid(unsafe_code)]

use crate::benchmark::{run_benchmark_suite, save_benchmark_report};
use crate::orchestrator::run_standalone_assay;
use crate::pillars::{probe_all_pillars, running_binary_sha256, PillarPaths};
use crate::types::{AssayRequest, TriadMode, TRIAD_SCHEMA_VERSION, TRIAD_VERSION};
use anyhow::Result;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Lightweight JSON-RPC 2.0 stdio MCP server exposing the common Triad orchestration interface.
/// All three underlying pillars remain completely independent binaries invoked on demand.
pub async fn serve_mcp_stdio(paths: PillarPaths, data_dir: PathBuf) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = (&mut reader)
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE_BYTES {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "Frame exceeds 8 MiB limit" }
            });
            stdout.write_all(err.to_string().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
            continue;
        }

        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim().trim_start_matches('\u{FEFF}');
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                stdout.write_all(err.to_string().as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };

        let Some(id) = req.get("id").cloned() else {
            continue;
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "triad-gate", "version": TRIAD_VERSION },
                    "instructions": "Unified zero-coupling orchestrator for ChronoFact, SPINE, and Custodian Seal supporting independent, pairwise, and full-triad verification."
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "triad_status",
                            "description": "Check live health and SHA-256 binary provenance of ChronoFact, SPINE, and Custodian Seal.",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "triad_assay",
                            "description": "Run a prompt, code diff, PR metadata, or repo against any subset (1, 2, or all 3) of ChronoFact, SPINE, and Custodian Seal.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "mode": { "type": "string", "description": "triad_all | cf_only | sp_only | cs_only | cf_sp | cf_cs | sp_cs | baseline" },
                                    "prompt": { "type": "string" },
                                    "prior_claim": { "type": "string" },
                                    "code": { "type": "string" },
                                    "file_path": { "type": "string" },
                                    "pr_metadata": { "type": "string" },
                                    "spec_text": { "type": "string" },
                                    "reality_level": { "type": "integer", "default": 4 }
                                }
                            }
                        },
                        {
                            "name": "triad_bench",
                            "description": "Run the live independent + pairwise + full-triad ablation and cross-poisoning benchmark suite.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "profile": { "type": "string", "enum": ["fast", "full"], "default": "fast" },
                                    "suite": { "type": "string" }
                                }
                            }
                        }
                    ]
                }
            }),
            "tools/call" => {
                let name = req
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let args = req
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(name, &args, &paths, &data_dir).await {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }],
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Triad Gate error: {e}") }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        stdout.write_all(resp.to_string().as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }

    Ok(())
}

async fn dispatch_tool(
    name: &str,
    args: &Value,
    paths: &PillarPaths,
    data_dir: &Path,
) -> Result<Value> {
    match name {
        "triad_status" => {
            let pillars = probe_all_pillars(paths).await;
            Ok(json!({
                "schema_version": TRIAD_SCHEMA_VERSION,
                "version": TRIAD_VERSION,
                "binary_sha256": running_binary_sha256(),
                "timestamp_utc": Utc::now().to_rfc3339(),
                "all_healthy": pillars.iter().all(|p| p.healthy),
                "pillars": pillars
            }))
        }
        "triad_assay" => {
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .and_then(TriadMode::from_key)
                .unwrap_or(TriadMode::ALL_THREE);
            let req = AssayRequest {
                label: "MCP Triad Assay".to_string(),
                mode,
                prompt: args
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                prior_claim: args
                    .get("prior_claim")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                code: args
                    .get("code")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                file_path: args
                    .get("file_path")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                pr_metadata: args
                    .get("pr_metadata")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                spec_text: args
                    .get("spec_text")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                reality_level: args
                    .get("reality_level")
                    .and_then(Value::as_u64)
                    .unwrap_or(4)
                    .clamp(1, 4) as u8,
                ..AssayRequest::default()
            };
            let receipt = run_standalone_assay(paths, &req).await?;
            Ok(serde_json::to_value(receipt)?)
        }
        "triad_bench" => {
            let profile = args
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("fast");
            let suite = args.get("suite").and_then(Value::as_str);
            let report = run_benchmark_suite(paths, profile, suite).await?;
            let _ = save_benchmark_report(&report, &data_dir.join("latest_benchmark.json"));
            Ok(json!({
                "headline": report.headline(),
                "ablation_matrix": report.ablation_matrix,
                "redundancy": report.redundancy
            }))
        }
        _ => Err(anyhow::anyhow!("unknown tool: {name}")),
    }
}
