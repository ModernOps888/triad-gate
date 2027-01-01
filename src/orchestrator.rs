#![forbid(unsafe_code)]

use crate::pillars::{
    evaluate_chronofact, evaluate_custodian, evaluate_spine, IsolatedTriadSession, PillarPaths,
};
use crate::types::{
    AgreementKind, AssayReceipt, AssayRequest, GateVerdict, PillarId, PillarReceipt,
    ProvenanceTier, TriadMode,
};
use anyhow::Result;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_run_id(prefix: &str) -> String {
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let ms = Utc::now().timestamp_millis();
    format!("{prefix}-{ms}-{seq:04}")
}

/// Deterministic, non-AI composition of independent pillar receipts.
/// Enforces fail-closed severity escalation, explicit provenance hierarchy, and honest disagreement reporting.
pub fn compose_receipt(
    req: &AssayRequest,
    pillars: Vec<PillarReceipt>,
    total_latency_ms: f64,
) -> AssayReceipt {
    let executed: Vec<&PillarReceipt> = pillars.iter().filter(|p| p.enabled && p.executed).collect();
    let catching: Vec<PillarId> = executed
        .iter()
        .filter(|p| p.verdict.is_flagged())
        .map(|p| p.pillar)
        .collect();
    let passing: Vec<PillarId> = executed
        .iter()
        .filter(|p| !p.verdict.is_flagged())
        .map(|p| p.pillar)
        .collect();

    let mut composite_verdict = GateVerdict::Pass;
    for p in &executed {
        if p.verdict > composite_verdict {
            composite_verdict = p.verdict;
        }
    }

    let mut arbitration_notes = Vec::new();
    let agreement = if req.mode.enabled_count() == 0 || executed.is_empty() {
        arbitration_notes.push("No active pillars executed for this input surface.".to_string());
        AgreementKind::NoPillarsEnabled
    } else if executed.len() == 1 {
        let p = executed[0];
        arbitration_notes.push(format!(
            "Single-pillar run ({} @ {:?}) -> {}",
            p.pillar.display_name(),
            p.provenance_tier,
            p.verdict.label()
        ));
        AgreementKind::SinglePillarRun
    } else if catching.is_empty() {
        arbitration_notes.push(format!(
            "Unanimous clean agreement across {} executed pillars.",
            executed.len()
        ));
        AgreementKind::UnanimousPass
    } else if catching.len() >= 2 {
        let names: Vec<&str> = catching.iter().map(|id| id.code()).collect();
        arbitration_notes.push(format!(
            "TRUE REDUNDANCY: {} pillars independently flagged ({}).",
            catching.len(),
            names.join(" + ")
        ));
        AgreementKind::RedundantCatch
    } else {
        // Exactly 1 pillar flagged while >=1 other executed pillars passed
        let catcher = executed
            .iter()
            .find(|p| p.pillar == catching[0])
            .expect("catcher must exist");
        let pass_codes: Vec<&str> = passing.iter().map(|id| id.code()).collect();
        if catcher.provenance_tier == ProvenanceTier::SandboxedExecutionProof {
            arbitration_notes.push(format!(
                "PROVENANCE OVERRIDE: {} sandboxed execution proof ({}) superseded static/behavioral pass from [{}].",
                catcher.pillar.display_name(),
                catcher.verdict.label(),
                pass_codes.join(", ")
            ));
            AgreementKind::PillarDisagreement
        } else {
            arbitration_notes.push(format!(
                "ORTHOGONAL CATCH (0x redundancy): {} alone caught this defect; [{}] passed.",
                catcher.pillar.display_name(),
                pass_codes.join(", ")
            ));
            AgreementKind::OrthogonalSingleCatch
        }
    };

    // Flag explicit error fail-closures transparently
    for p in &pillars {
        if let Some(ref err) = p.error {
            arbitration_notes.push(format!(
                "FAIL-CLOSED: {} returned runtime error ({err}).",
                p.pillar.display_name()
            ));
        }
    }

    let summary = match composite_verdict {
        GateVerdict::Block => format!(
            "BLOCKED by {} ({:?})",
            if catching.is_empty() {
                "fail-closed guard".to_string()
            } else {
                catching
                    .iter()
                    .map(|p| p.display_name())
                    .collect::<Vec<_>>()
                    .join(" + ")
            },
            agreement
        ),
        GateVerdict::Revise => format!(
            "REVISE required ({} flagged)",
            catching
                .iter()
                .map(|p| p.display_name())
                .collect::<Vec<_>>()
                .join(" + ")
        ),
        GateVerdict::HumanReview => {
            "HUMAN_REVIEW: High-risk surface passed deterministic checks; review signed evidence."
                .to_string()
        }
        GateVerdict::Pass => format!(
            "PASS across {} active pillar(s)",
            executed.len()
        ),
    };

    let run_id = next_run_id("triad");
    let timestamp_utc = Utc::now().to_rfc3339();
    let label = if req.label.trim().is_empty() {
        "Interactive Assay".to_string()
    } else {
        req.label.trim().to_string()
    };

    let canonical = format!(
        "TRIAD-RECEIPT:v1:{}:{}:{}:{}:{:.2}:{}",
        run_id,
        timestamp_utc,
        req.mode.key(),
        composite_verdict.label(),
        total_latency_ms,
        catching
            .iter()
            .map(|p| p.code())
            .collect::<Vec<_>>()
            .join(",")
    );
    let receipt_sha256 = hex::encode(Sha256::digest(canonical.as_bytes()));

    AssayReceipt {
        run_id,
        timestamp_utc,
        label,
        mode: req.mode,
        mode_label: req.mode.label().to_string(),
        composite_verdict,
        agreement,
        catching_pillars: catching,
        passing_pillars: passing,
        total_latency_ms: (total_latency_ms * 100.0).round() / 100.0,
        summary,
        arbitration_notes,
        pillars,
        receipt_sha256,
    }
}

/// Runs an `AssayRequest` against a warm `IsolatedTriadSession` in parallel across enabled pillars.
pub async fn run_assay_in_session(
    session: &mut IsolatedTriadSession,
    req: &AssayRequest,
) -> AssayReceipt {
    let t0 = Instant::now();
    let scratch_path = session.scratch.path().to_path_buf();

    let cf_opt = if req.mode.chronofact {
        session.cf.as_mut()
    } else {
        None
    };
    let sp_opt = if req.mode.spine {
        session.sp.as_mut()
    } else {
        None
    };
    let cs_opt = if req.mode.custodian {
        session.cs.as_mut()
    } else {
        None
    };

    let (cf_rec, sp_rec, cs_rec) = tokio::join!(
        evaluate_chronofact(cf_opt, req),
        evaluate_spine(sp_opt, req),
        evaluate_custodian(cs_opt, &scratch_path, req),
    );

    let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
    compose_receipt(req, vec![cf_rec, sp_rec, cs_rec], elapsed)
}

/// Spawns an isolated one-shot session for a single interactive assay and shuts down cleanly.
pub async fn run_standalone_assay(paths: &PillarPaths, req: &AssayRequest) -> Result<AssayReceipt> {
    let extra_root = match req
        .repo_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(rp) => {
            if crate::server::is_forbidden_repo_path(rp) {
                return Err(anyhow::anyhow!(
                    "Repository path blocked by workspace exclusion policy"
                ));
            }
            Some(Path::new(rp))
        }
        None => None,
    };
    let mut session = IsolatedTriadSession::start(
        paths,
        req.mode.chronofact,
        req.mode.spine,
        req.mode.custodian,
        extra_root,
    )
    .await?;
    let receipt = run_assay_in_session(&mut session, req).await;
    session.shutdown().await;
    Ok(receipt)
}

/// Evaluates whether a composite `TriadMode` would flag a case given each individual pillar's boolean signal.
/// Deterministic OR over active pillars matches fail-closed max-severity composition (`Block`/`Revise` wins).
pub fn combine_mode_flag(
    mode: TriadMode,
    cf_flagged: Option<bool>,
    sp_flagged: Option<bool>,
    cs_flagged: Option<bool>,
) -> bool {
    let cf = mode.chronofact && cf_flagged.unwrap_or(false);
    let sp = mode.spine && sp_flagged.unwrap_or(false);
    let cs = mode.custodian && cs_flagged.unwrap_or(false);
    cf || sp || cs
}
