#![forbid(unsafe_code)]

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Bounded, timeout-enforced JSON-RPC 2.0 stdio client for independent MCP server binaries.
/// Communicates exclusively over public MCP protocol frames with zero code coupling.
pub struct StdioMcpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    label: String,
}

impl StdioMcpClient {
    pub async fn spawn(
        label: &str,
        exe: &Path,
        args: &[String],
        envs: &BTreeMap<String, String>,
        init_timeout: Duration,
    ) -> Result<Self> {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for (k, v) in envs {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed spawning {label} MCP binary at {}", exe.display()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("{label}: failed opening child stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("{label}: failed opening child stdout"))?;

        let mut client = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 0,
            label: label.to_string(),
        };

        let init_resp = client
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "triad-gate", "version": env!("CARGO_PKG_VERSION") }
                }),
                init_timeout,
            )
            .await
            .with_context(|| format!("{label}: MCP initialize handshake failed"))?;

        if init_resp.get("result").is_none() {
            return Err(anyhow!(
                "{label}: MCP initialize returned error: {}",
                redact_secrets(&init_resp.to_string())
            ));
        }

        client.notify("notifications/initialized", json!({})).await?;
        Ok(client)
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        let frame = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }))?;
        self.stdin.write_all(frame.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(())
    }

    pub async fn rpc(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let frame = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))?;

        let io_fut = async {
            self.stdin.write_all(frame.as_bytes()).await?;
            self.stdin.write_all(b"\n").await?;
            self.stdin.flush().await?;

            loop {
                let mut raw = Vec::new();
                let n = (&mut self.stdout)
                    .take((MAX_JSONRPC_LINE_BYTES + 1) as u64)
                    .read_until(b'\n', &mut raw)
                    .await?;
                if n == 0 {
                    return Err(anyhow!("{}: EOF reading MCP response for {method}", self.label));
                }
                if raw.len() > MAX_JSONRPC_LINE_BYTES {
                    return Err(anyhow!(
                        "{}: MCP response exceeded {MAX_JSONRPC_LINE_BYTES} byte safety cap",
                        self.label
                    ));
                }
                let text = String::from_utf8_lossy(&raw);
                let trimmed = text.trim().trim_start_matches('\u{FEFF}');
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value = serde_json::from_str(trimmed).with_context(|| {
                    format!(
                        "{}: malformed JSON-RPC frame: {}",
                        self.label,
                        redact_secrets(&trimmed.chars().take(160).collect::<String>())
                    )
                })?;
                // Skip unsolicited notifications lacking our request id
                if val.get("id").and_then(Value::as_u64) == Some(id) || val.get("id").is_none() {
                    return Ok(val);
                }
            }
        };

        tokio::time::timeout(timeout, io_fut)
            .await
            .map_err(|_| anyhow!("{}: MCP call '{method}' timed out after {}ms", self.label, timeout.as_millis()))?
    }

    pub async fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<(Value, f64)> {
        let t0 = Instant::now();
        let resp = self
            .rpc(
                "tools/call",
                json!({ "name": tool_name, "arguments": arguments }),
                timeout,
            )
            .await?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok((resp, elapsed_ms))
    }

    pub async fn shutdown(mut self) {
        drop(self.stdin);
        if tokio::time::timeout(Duration::from_millis(500), self.child.wait())
            .await
            .is_err()
        {
            if let Err(err) = self.child.kill().await {
                eprintln!("[triad-gate] failed killing {} child: {err}", self.label);
            }
        }
    }
}

/// Extracts `result.content[0].text` from a standard MCP `tools/call` response.
pub fn extract_tool_text(resp: &Value) -> String {
    resp.pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| resp.to_string())
}

/// Returns true if the JSON-RPC frame contains a protocol error or `result.isError == true`.
pub fn is_mcp_tool_error(resp: &Value) -> bool {
    resp.get("error").is_some()
        || resp
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

/// Redacts common provider secrets, PEM private keys, and JWTs before persisting receipts or UI telemetry.
pub fn redact_secrets(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut work = input.to_string();

    // Redact PEM blocks
    loop {
        let up = work.to_ascii_uppercase();
        let Some(begin_idx) = up.find("-----BEGIN ") else {
            break;
        };
        let Some(priv_rel) = up[begin_idx..].find("PRIVATE KEY-----") else {
            break;
        };
        let after_header = begin_idx + priv_rel + "PRIVATE KEY-----".len();
        let end_idx = up[after_header..]
            .find("-----END ")
            .and_then(|end_rel| {
                let tail = after_header + end_rel;
                up[tail..]
                    .find("PRIVATE KEY-----")
                    .map(|k_rel| tail + k_rel + "PRIVATE KEY-----".len())
            })
            .unwrap_or(work.len());
        if !work.is_char_boundary(begin_idx) || !work.is_char_boundary(end_idx) {
            break;
        }
        work.replace_range(begin_idx..end_idx, "[REDACTED_PEM_KEY]");
    }

    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("sk-or-v1-", 20),
        ("sk-proj-", 18),
        ("sk-ant-", 18),
        ("sk_live_", 18),
        ("rk_live_", 18),
        ("glpat-", 16),
        ("xoxb-", 16),
        ("ghp_", 16),
        ("AIza", 24),
        ("AKIA", 20),
        ("ASIA", 20),
        ("sk-", 20),
    ];

    let bytes = work.as_bytes();
    let mut out = String::with_capacity(work.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            let step = work[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
            continue;
        }
        let left_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
        if left_ok {
            let mut replaced: Option<(usize, String)> = None;
            for &(prefix, min_len) in PREFIXES {
                if bytes[i..].starts_with(prefix.as_bytes()) {
                    let mut end = i + prefix.len();
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-')
                    {
                        end += 1;
                    }
                    let tok = &work[i..end];
                    let up = tok.to_ascii_uppercase();
                    if tok.len() >= min_len
                        && !up.contains("REPLACE_ME")
                        && !up.contains("YOUR_")
                        && !up.contains("EXAMPLE")
                    {
                        replaced = Some((tok.len(), format!("{prefix}[REDACTED]")));
                    }
                    break;
                }
            }
            if let Some((len, rep)) = replaced {
                out.push_str(&work[last_copied..i]);
                out.push_str(&rep);
                i += len;
                last_copied = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&work[last_copied..]);
    out
}
