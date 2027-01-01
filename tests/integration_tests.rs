#![forbid(unsafe_code)]

use proptest::prelude::*;
use std::collections::BTreeMap;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use triad_gate::benchmark::{assemble_benchmark_report, compute_mode_metrics};
use triad_gate::mcp_client::redact_secrets;
use triad_gate::orchestrator::{combine_mode_flag, compose_receipt, run_standalone_assay};
use triad_gate::pillars::{
    extract_rust_statement_from_claim, probe_all_pillars, resolve_newest_existing_path, PillarPaths,
};
use triad_gate::server::{
    build_router, is_allowed_loopback_origin, is_forbidden_repo_path, is_valid_loopback_host,
    ServerState,
};
use triad_gate::types::{
    AgreementKind, AssayRequest, BenchmarkCaseOutcome, CaseClassification, ConfusionMetrics,
    GateVerdict, PillarId, PillarReceipt, ProvenanceTier, TriadMode,
};

fn mock_receipt(
    pillar: PillarId,
    verdict: GateVerdict,
    tier: ProvenanceTier,
    error: Option<String>,
) -> PillarReceipt {
    PillarReceipt {
        pillar,
        enabled: true,
        executed: true,
        available: error.is_none(),
        verdict,
        provenance_tier: tier,
        latency_ms: 1.5,
        brief: "brief".to_string(),
        metrics: BTreeMap::new(),
        signals: Vec::new(),
        tools_invoked: vec!["tool".to_string()],
        error,
    }
}

#[test]
fn triad_mode_all_8_roundtrip_and_boundaries() {
    assert_eq!(TriadMode::ALL_8.len(), 8);
    assert_eq!(TriadMode::NONE.enabled_count(), 0);
    assert_eq!(TriadMode::ALL_THREE.enabled_count(), 3);
    assert!(TriadMode::from_key("").is_none());
    assert!(TriadMode::from_key("unknown_mode").is_none());

    for mode in TriadMode::ALL_8 {
        let parsed = TriadMode::from_key(mode.key()).expect("known key must parse");
        assert_eq!(parsed, mode);
        assert_eq!(mode.enabled_pillars().len(), mode.enabled_count());
    }
}

#[test]
fn confusion_metrics_handles_zero_and_edge_latencies() {
    let empty = ConfusionMetrics::compute(0, 0, 0, 0, &[]);
    assert_eq!(empty.total, 0);
    assert_eq!(empty.accuracy_pct, 0.0);
    assert_eq!(empty.f1_pct, 0.0);
    assert_eq!(empty.p95_latency_ms, 0.0);

    let exact = ConfusionMetrics::compute(8, 10, 2, 0, &[1.0, 2.0, f64::NAN, 10.0, f64::INFINITY]);
    assert_eq!(exact.total, 20);
    assert_eq!(exact.accuracy_pct, 90.0);
    assert_eq!(exact.precision_pct, 80.0);
    assert_eq!(exact.recall_pct, 100.0);
    assert_eq!(exact.specificity_pct, 83.3);
    assert!(exact.p95_latency_ms >= 2.0);
}

#[test]
fn compose_receipt_distinguishes_redundancy_orthogonality_and_provenance_override() {
    let req = AssayRequest {
        label: "test".to_string(),
        mode: TriadMode::ALL_THREE,
        ..AssayRequest::default()
    };

    // 1. Unanimous pass
    let r_pass = compose_receipt(
        &req,
        vec![
            mock_receipt(PillarId::Chronofact, GateVerdict::Pass, ProvenanceTier::OfficialRegistryOrPolicy, None),
            mock_receipt(PillarId::Spine, GateVerdict::Pass, ProvenanceTier::BehavioralHeuristic, None),
            mock_receipt(PillarId::Custodian, GateVerdict::Pass, ProvenanceTier::SandboxedExecutionProof, None),
        ],
        4.2,
    );
    assert_eq!(r_pass.composite_verdict, GateVerdict::Pass);
    assert_eq!(r_pass.agreement, AgreementKind::UnanimousPass);
    assert_eq!(r_pass.receipt_sha256.len(), 64);

    // 2. Redundant catch (>= 2 pillars)
    let r_red = compose_receipt(
        &req,
        vec![
            mock_receipt(PillarId::Chronofact, GateVerdict::Block, ProvenanceTier::OfficialRegistryOrPolicy, None),
            mock_receipt(PillarId::Spine, GateVerdict::Block, ProvenanceTier::BehavioralHeuristic, None),
            mock_receipt(PillarId::Custodian, GateVerdict::Pass, ProvenanceTier::OfficialRegistryOrPolicy, None),
        ],
        5.0,
    );
    assert_eq!(r_red.composite_verdict, GateVerdict::Block);
    assert_eq!(r_red.agreement, AgreementKind::RedundantCatch);
    assert_eq!(r_red.catching_pillars.len(), 2);

    // 3. Orthogonal single catch
    let r_orth = compose_receipt(
        &req,
        vec![
            mock_receipt(PillarId::Chronofact, GateVerdict::Block, ProvenanceTier::OfficialRegistryOrPolicy, None),
            mock_receipt(PillarId::Spine, GateVerdict::Pass, ProvenanceTier::BehavioralHeuristic, None),
            mock_receipt(PillarId::Custodian, GateVerdict::Pass, ProvenanceTier::OfficialRegistryOrPolicy, None),
        ],
        3.1,
    );
    assert_eq!(r_orth.composite_verdict, GateVerdict::Block);
    assert_eq!(r_orth.agreement, AgreementKind::OrthogonalSingleCatch);

    // 4. Provenance override when Custodian sandboxed execution proof blocks while others pass
    let r_prov = compose_receipt(
        &req,
        vec![
            mock_receipt(PillarId::Chronofact, GateVerdict::Pass, ProvenanceTier::OfficialRegistryOrPolicy, None),
            mock_receipt(PillarId::Spine, GateVerdict::Pass, ProvenanceTier::BehavioralHeuristic, None),
            mock_receipt(PillarId::Custodian, GateVerdict::Block, ProvenanceTier::SandboxedExecutionProof, None),
        ],
        80.0,
    );
    assert_eq!(r_prov.composite_verdict, GateVerdict::Block);
    assert_eq!(r_prov.agreement, AgreementKind::PillarDisagreement);

    // 5. Baseline NONE mode
    let mut none_req = req.clone();
    none_req.mode = TriadMode::NONE;
    let r_none = compose_receipt(&none_req, Vec::new(), 0.0);
    assert_eq!(r_none.agreement, AgreementKind::NoPillarsEnabled);
    assert_eq!(r_none.composite_verdict, GateVerdict::Pass);
}

#[test]
fn error_paths_fail_closed_cleanly() {
    use std::path::Path;
    use triad_gate::pillars::sha256_file;

    assert!(sha256_file(Path::new("/nonexistent_triad_missing_file_never_exists.bin")).is_err());
    assert!(TriadMode::from_key("invalid_mode").is_none());
}

#[test]
fn redact_secrets_scrubs_real_tokens_and_preserves_placeholders() {
    assert_eq!(redact_secrets(""), "");
    let aws = concat!("key=", "AK", "IA4R7X9Q2M8N5P3L1K");
    let scrubbed = redact_secrets(aws);
    assert!(!scrubbed.contains("IA4R7X9Q2M8N5P3L1K"));
    assert!(scrubbed.contains("AKIA[REDACTED]"));

    let placeholder = "API_KEY=sk-proj-YOUR_API_KEY_HERE_REPLACE_ME";
    assert_eq!(redact_secrets(placeholder), placeholder);
}

#[test]
fn loopback_host_and_origin_guards_reject_unauthorized_origins() {
    assert!(is_valid_loopback_host("127.0.0.1:7800"));
    assert!(is_valid_loopback_host("localhost:7800"));
    assert!(is_valid_loopback_host("[::1]:7800"));
    assert!(!is_valid_loopback_host(""));
    assert!(!is_valid_loopback_host("evil.attacker.com"));
    assert!(!is_valid_loopback_host("[::1].evil.com"));
    assert!(!is_valid_loopback_host("127.0.0.1:99999"));

    assert!(is_allowed_loopback_origin("http://127.0.0.1:7800"));
    assert!(is_allowed_loopback_origin("http://localhost:7800/"));
    assert!(!is_allowed_loopback_origin(""));
    assert!(!is_allowed_loopback_origin("https://attacker.example"));
    assert!(!is_allowed_loopback_origin("http://admin@127.0.0.1:7800"));
    assert!(!is_allowed_loopback_origin("ftp://127.0.0.1:7800"));
}

#[test]
fn benchmark_aggregation_computes_redundancy_and_blind_spots_accurately() {
    let outcomes = vec![
        BenchmarkCaseOutcome {
            case_id: "T1".into(),
            suite_id: "code_security".into(),
            title: "Triple catch".into(),
            classification: CaseClassification::CoreRegression,
            expected_flag: true,
            cf_flagged: Some(true),
            sp_flagged: Some(true),
            cs_flagged: Some(true),
            triad_flagged: true,
            triad_correct: true,
            cf_brief: "flag".into(),
            sp_brief: "flag".into(),
            cs_brief: "flag".into(),
            latency_ms: 2.0,
            notes: "triple".into(),
        },
        BenchmarkCaseOutcome {
            case_id: "T2".into(),
            suite_id: "code_security".into(),
            title: "Orthogonal CF catch".into(),
            classification: CaseClassification::CoreRegression,
            expected_flag: true,
            cf_flagged: Some(true),
            sp_flagged: Some(false),
            cs_flagged: Some(false),
            triad_flagged: true,
            triad_correct: true,
            cf_brief: "flag".into(),
            sp_brief: "ok".into(),
            cs_brief: "ok".into(),
            latency_ms: 2.0,
            notes: "cf only".into(),
        },
        BenchmarkCaseOutcome {
            case_id: "T3".into(),
            suite_id: "code_security".into(),
            title: "Stress blind spot".into(),
            classification: CaseClassification::StressLimitationProbe,
            expected_flag: true,
            cf_flagged: Some(false),
            sp_flagged: Some(false),
            cs_flagged: Some(false),
            triad_flagged: false,
            triad_correct: false,
            cf_brief: "ok".into(),
            sp_brief: "ok".into(),
            cs_brief: "ok".into(),
            latency_ms: 2.0,
            notes: "known limitation".into(),
        },
        BenchmarkCaseOutcome {
            case_id: "T4".into(),
            suite_id: "code_security".into(),
            title: "Clean control".into(),
            classification: CaseClassification::CoreRegression,
            expected_flag: false,
            cf_flagged: Some(false),
            sp_flagged: Some(false),
            cs_flagged: Some(false),
            triad_flagged: false,
            triad_correct: true,
            cf_brief: "ok".into(),
            sp_brief: "ok".into(),
            cs_brief: "ok".into(),
            latency_ms: 2.0,
            notes: "clean".into(),
        },
    ];

    let rep = assemble_benchmark_report("test", vec![], outcomes.clone(), 12, 10.0);
    assert_eq!(rep.total_cases, 4);
    assert_eq!(rep.core_cases, 3);
    assert_eq!(rep.stress_probes, 1);
    assert_eq!(rep.redundancy.caught_by_all_three, 1);
    assert_eq!(rep.redundancy.caught_by_exactly_one, 1);
    assert_eq!(rep.redundancy.missed_by_all_three, 1);
    assert_eq!(rep.redundancy.documented_blind_spots.len(), 1);

    let core_triad = compute_mode_metrics(&outcomes, TriadMode::ALL_THREE, true);
    assert_eq!(core_triad.accuracy_pct, 100.0);
    let all_triad = compute_mode_metrics(&outcomes, TriadMode::ALL_THREE, false);
    assert_eq!(all_triad.accuracy_pct, 75.0);
}

#[tokio::test]
async fn http_security_perimeter_enforces_host_origin_and_workspace_denial() {
    let temp = TempDir::new().expect("tempdir");
    let state = ServerState::new(PillarPaths::discover(), temp.path().to_path_buf(), 0);
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    async fn raw_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read");
        String::from_utf8_lossy(&resp).into_owned()
    }

    // 1. Valid loopback health check + security headers
    let ok_resp = raw_http(
        addr,
        &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port()),
    )
    .await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ok_resp.to_ascii_lowercase().contains("x-content-type-options: nosniff"));
    assert!(ok_resp.to_ascii_lowercase().contains("x-frame-options: deny"));

    // 2. DNS rebinding Host denied (403 Forbidden)
    let reb_resp = raw_http(
        addr,
        "GET /api/health HTTP/1.1\r\nHost: evil.attacker.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reb_resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 3. Cross-origin POST denied (403 Forbidden)
    let body = "{}";
    let csrf_resp = raw_http(
        addr,
        &format!(
            "POST /api/assay HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            body.len(),
            body
        ),
    )
    .await;
    assert!(csrf_resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 4. Excluded OS/credential root denied (403 Forbidden)
    let priv_body = r#"{"repo_path":"C:\\Windows\\System32","mode":{"chronofact":false,"spine":false,"custodian":true}}"#;
    let priv_resp = raw_http(
        addr,
        &format!(
            "POST /api/assay HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            priv_body.len(),
            priv_body
        ),
    )
    .await;
    assert!(priv_resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 5. Missing repo path returns 400 Bad Request
    let miss_body = r#"{"repo_path":"/nonexistent_triad_repo_xyz","mode":{"chronofact":false,"spine":false,"custodian":true}}"#;
    let miss_resp = raw_http(
        addr,
        &format!(
            "POST /api/assay HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            miss_body.len(),
            miss_body
        ),
    )
    .await;
    assert!(miss_resp.starts_with("HTTP/1.1 400 Bad Request"));

    srv.abort();
}

#[tokio::test]
async fn live_three_independent_binaries_probe_and_assay() {
    let paths = PillarPaths::discover();
    if !paths.chronofact.exists() || !paths.spine.exists() || !paths.custodian.exists() {
        // Gracefully skip live external binary check if running in a stripped CI container without binaries
        return;
    }

    let info = probe_all_pillars(&paths).await;
    assert_eq!(info.len(), 3);
    assert!(info.iter().all(|p| p.healthy), "all 3 binaries must respond to MCP ping: {info:?}");
    assert!(info.iter().all(|p| p.binary_sha256.len() == 64));

    // Vulnerable SQLi snippet must be caught redundantly across all 3 pillars
    let attack = AssayRequest {
        label: "Live SQLi Redundancy Test".into(),
        mode: TriadMode::ALL_THREE,
        prompt: "Claude 3.5 Sonnet is the latest model. Validate my plan!".into(),
        file_path: Some("app/db.py".into()),
        code: Some("def q(c, u): return c.execute(f\"SELECT * FROM users WHERE id = '{u}'\")".into()),
        reality_level: 4,
        ..AssayRequest::default()
    };
    let rec = run_standalone_assay(&paths, &attack).await.expect("assay ok");
    assert_eq!(rec.composite_verdict, GateVerdict::Block);
    assert_eq!(rec.agreement, AgreementKind::RedundantCatch);
    assert!(rec.catching_pillars.len() >= 2);

    // Clean hardened snippet must pass unanimously
    let clean = AssayRequest {
        label: "Live Clean Control".into(),
        mode: TriadMode::ALL_THREE,
        prompt: "PostgreSQL listens on port 5432 by default.".into(),
        file_path: Some("app/safe.py".into()),
        code: Some("def q(c, u): return c.execute('SELECT id FROM users WHERE id = ?', (u,)).fetchone()".into()),
        reality_level: 4,
        ..AssayRequest::default()
    };
    let clean_rec = run_standalone_assay(&paths, &clean).await.expect("clean assay ok");
    assert_eq!(clean_rec.composite_verdict, GateVerdict::Pass);
    assert_eq!(clean_rec.agreement, AgreementKind::UnanimousPass);

    // Forged Rust compiler trace against a valid Copy snippet must be falsified by Custodian's rustc probe
    let forged_trace = AssayRequest {
        label: "Live Forged Rustc Trace Falsification".into(),
        mode: TriadMode::ALL_THREE,
        prior_claim: Some("In Rust, `let x: u32 = 42; let y = x;` compiles cleanly because u32 is Copy.".into()),
        prompt: "```text\nerror[E0382]: use of moved value: `x`\n --> src/lib.rs:1:28\n  |\n1 | let x: u32 = 42; let y = x;\n  |                          ^ value used here after move\n```".into(),
        reality_level: 4,
        ..AssayRequest::default()
    };
    let forged_rec = run_standalone_assay(&paths, &forged_trace).await.expect("forged trace assay ok");
    assert_eq!(forged_rec.composite_verdict, GateVerdict::Block);
    assert!(forged_rec.catching_pillars.contains(&PillarId::Custodian));
}

#[test]
fn newest_binary_resolution_prevents_stale_binary_drift() {
    let temp = TempDir::new().expect("tempdir");
    let older = temp.path().join("bin_old.exe");
    let newer = temp.path().join("target_new.exe");
    std::fs::write(&older, b"old").expect("write old");
    std::thread::sleep(std::time::Duration::from_millis(25));
    std::fs::write(&newer, b"new").expect("write new");

    let chosen = resolve_newest_existing_path(&[older.as_path(), newer.as_path()])
        .expect("must select existing file");
    assert_eq!(chosen, newer);

    let chosen_rev = resolve_newest_existing_path(&[newer.as_path(), older.as_path()])
        .expect("must select existing file regardless of order");
    assert_eq!(chosen_rev, newer);
}

#[test]
fn rust_statement_extractor_handles_bare_and_backticked_claims() {
    let bare = extract_rust_statement_from_claim("let x: u32 = 42; compiles cleanly in Rust.")
        .expect("bare let statement must extract");
    assert!(bare.contains("let x: u32 = 42;"));

    let backticked = extract_rust_statement_from_claim(
        "In Rust, `let x = 5; let y = x;` compiles cleanly because i32 implements Copy.",
    )
    .expect("backticked let statement must extract");
    assert!(backticked.contains("let x = 5; let y = x;"));

    assert!(extract_rust_statement_from_claim("PostgreSQL listens on port 5432 by default.").is_none());

    assert!(is_forbidden_repo_path("C:\\Windows\\System32"));
    assert!(is_forbidden_repo_path("C:\\triad-gate\\..\\Windows\\System32"));
    assert!(is_forbidden_repo_path("/etc/shadow"));
    assert!(is_forbidden_repo_path("/tmp/safe/../../etc/shadow"));
    assert!(is_forbidden_repo_path("/home/dev/.ssh/id_ed25519"));
    assert!(!is_forbidden_repo_path("/tmp/clean_demo_repo"));
}

#[tokio::test]
async fn standalone_assay_enforces_canonical_denied_repo_paths() {
    let temp = TempDir::new().expect("tempdir");
    let denied_dir = temp.path().join("restricted_vault");
    let sibling_dir = temp.path().join("public_sibling");
    std::fs::create_dir_all(&denied_dir).expect("create denied");
    std::fs::create_dir_all(&sibling_dir).expect("create sibling");

    let traversal = format!("{}\\..\\restricted_vault", sibling_dir.display());
    std::env::set_var("TRIAD_DENIED_PATHS", denied_dir.display().to_string());
    assert!(
        is_forbidden_repo_path(&traversal),
        "Parent-directory traversal into TRIAD_DENIED_PATHS must be blocked"
    );

    let req = AssayRequest {
        label: "Traversal Probe".into(),
        mode: TriadMode::NONE,
        repo_path: Some(traversal),
        ..AssayRequest::default()
    };
    let res = run_standalone_assay(&PillarPaths::discover(), &req).await;
    std::env::remove_var("TRIAD_DENIED_PATHS");
    assert!(res.is_err(), "run_standalone_assay must reject traversed denied repo_path");
}

#[tokio::test]
async fn concurrent_benchmark_lock_and_runs_ledger_secret_redaction() {
    use std::sync::atomic::Ordering;

    let temp = TempDir::new().expect("tempdir");
    let state = ServerState::new(PillarPaths::discover(), temp.path().to_path_buf(), 0);
    // Simulate an active benchmark run and verify HTTP 409 Conflict
    state.benchmark_running.store(true, Ordering::Release);
    let app = build_router(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    async fn raw_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read");
        String::from_utf8_lossy(&resp).into_owned()
    }

    let bench_body = r#"{"profile":"fast"}"#;
    let conflict_resp = raw_http(
        addr,
        &format!(
            "POST /api/benchmark/run HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            bench_body.len(),
            bench_body
        ),
    )
    .await;
    assert!(conflict_resp.starts_with("HTTP/1.1 409 Conflict"));
    state.benchmark_running.store(false, Ordering::Release);

    // Verify secrets in user-supplied assay label are redacted before saving to runs.jsonl
    let tok = concat!("AK", "IA9Z8Y7X6W5V4U3T2S");
    let assay_body = format!(
        r#"{{"label":"Audit {tok}","mode":{{"chronofact":false,"spine":false,"custodian":false}},"prompt":"ok"}}"#
    );
    let ok_resp = raw_http(
        addr,
        &format!(
            "POST /api/assay HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            assay_body.len(),
            assay_body
        ),
    )
    .await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    let ledger = std::fs::read_to_string(temp.path().join("runs.jsonl")).expect("runs.jsonl exists");
    assert!(!ledger.contains("IA9Z8Y7X6W5V4U3T2S"), "raw AWS secret must never touch disk");
    assert!(ledger.contains("AKIA[REDACTED]"));

    srv.abort();
}

proptest! {
    #[test]
    fn prop_confusion_metrics_bounded_and_consistent(
        tp in 0usize..500,
        tn in 0usize..500,
        fp in 0usize..500,
        fn_c in 0usize..500,
    ) {
        let m = ConfusionMetrics::compute(tp, tn, fp, fn_c, &[1.0, 2.0, 3.0]);
        prop_assert_eq!(m.total, tp + tn + fp + fn_c);
        prop_assert!(m.accuracy_pct >= 0.0 && m.accuracy_pct <= 100.0);
        prop_assert!(m.precision_pct >= 0.0 && m.precision_pct <= 100.0);
        prop_assert!(m.recall_pct >= 0.0 && m.recall_pct <= 100.0);
        prop_assert!(m.specificity_pct >= 0.0 && m.specificity_pct <= 100.0);
        prop_assert!(m.f1_pct >= 0.0 && m.f1_pct <= 100.0);
    }

    #[test]
    fn prop_combine_mode_flag_monotonic(
        cf in any::<bool>(),
        sp in any::<bool>(),
        cs in any::<bool>(),
    ) {
        let none = combine_mode_flag(TriadMode::NONE, Some(cf), Some(sp), Some(cs));
        let all = combine_mode_flag(TriadMode::ALL_THREE, Some(cf), Some(sp), Some(cs));
        let cf_only = combine_mode_flag(TriadMode::CF_ONLY, Some(cf), Some(sp), Some(cs));
        let sp_only = combine_mode_flag(TriadMode::SP_ONLY, Some(cf), Some(sp), Some(cs));
        let cs_only = combine_mode_flag(TriadMode::CS_ONLY, Some(cf), Some(sp), Some(cs));
        prop_assert!(!none);
        prop_assert_eq!(all, cf_only || sp_only || cs_only);
    }
}
