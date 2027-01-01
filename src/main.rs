#![forbid(unsafe_code)]

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use triad_gate::benchmark::{run_benchmark_suite, save_benchmark_report};
use triad_gate::mcp_server::serve_mcp_stdio;
use triad_gate::orchestrator::run_standalone_assay;
use triad_gate::pillars::{probe_all_pillars, resolve_triad_workspace_root, PillarPaths};
use triad_gate::server::serve_dashboard;
use triad_gate::types::{AssayRequest, TriadMode};

#[derive(Parser, Debug)]
#[command(
    name = "triad-gate",
    version,
    about = "Lightweight zero-coupling orchestration interface, ablation/cross-poisoning benchmark harness, and unified control-plane GUI for ChronoFact, SPINE, and Custodian Seal."
)]
struct Cli {
    /// Directory for persisted run ledger and latest benchmark receipts.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch the local loopback Triad Control Plane GUI dashboard (127.0.0.1).
    Serve {
        #[arg(long, default_value_t = 7800)]
        port: u16,
    },
    /// Probe live health and SHA-256 provenance of all 3 independent pillar binaries.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Run the independent + pairwise + full-triad ablation and cross-poisoning benchmark suite.
    Bench {
        /// Benchmark profile: `full` (190 live cases) or `fast` (quick smoke subset).
        #[arg(long, default_value = "full")]
        profile: String,
        /// Optional single suite filter (e.g. code_security, conflicting_sources, pushback_arbitration, custodian_live_repos, cross_poisoning, redundancy_overlap, prompt_ux).
        #[arg(long)]
        suite: Option<String>,
        /// Optional output JSON file path (also saved to `<data_dir>/latest_benchmark.json`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run a single interactive verification assay across any combination of the 3 pillars.
    Assay {
        /// Mode key: triad_all, cf_only, sp_only, cs_only, cf_sp, cf_cs, sp_cs, baseline.
        #[arg(long, default_value = "triad_all")]
        mode: String,
        #[arg(long, default_value = "")]
        prompt: String,
        #[arg(long)]
        prior_claim: Option<String>,
        #[arg(long)]
        code_file: Option<PathBuf>,
        #[arg(long)]
        repo_path: Option<String>,
        #[arg(long)]
        pr_metadata: Option<String>,
        #[arg(long)]
        spec_file: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        reality_level: u8,
        #[arg(long)]
        autopoison: bool,
    },
    /// Start lightweight JSON-RPC 2.0 stdio MCP server exposing the unified orchestration interface.
    Mcp,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = PillarPaths::discover();
    let data_dir = cli
        .data_dir
        .or_else(|| {
            std::env::var("TRIAD_DATA_DIR")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| resolve_triad_workspace_root().map(|ws| ws.join("results")))
        .unwrap_or_else(|| PathBuf::from("results"));

    match cli.command {
        Commands::Serve { port } => {
            serve_dashboard(paths, data_dir, port).await?;
        }
        Commands::Status { json: as_json } => {
            let info = probe_all_pillars(&paths).await;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("=== TRIAD GATE PILLAR STATUS ===");
                for p in &info {
                    println!(
                        "• {:<14} | {:<7} | {:>6.1} ms | sha256:{} | {}",
                        p.name,
                        if p.healthy { "ONLINE" } else { "OFFLINE" },
                        p.probe_latency_ms,
                        &p.binary_sha256.chars().take(12).collect::<String>(),
                        p.version_or_status
                    );
                }
            }
        }
        Commands::Bench {
            profile,
            suite,
            out,
        } => {
            println!(
                "Running Triad Gate live benchmark (profile={}, suite={})...",
                profile,
                suite.as_deref().unwrap_or("all")
            );
            let report = run_benchmark_suite(&paths, &profile, suite.as_deref()).await?;

            let latest_path = data_dir.join("latest_benchmark.json");
            save_benchmark_report(&report, &latest_path)?;
            if let Some(ref custom_out) = out {
                save_benchmark_report(&report, custom_out)?;
            }

            println!(
                "\n=== TRIAD GATE BENCHMARK COMPLETE (N={} | Core={} | Stress Probes={} | Calls={} | {:.1} ms) ===",
                report.total_cases,
                report.core_cases,
                report.stress_probes,
                report.total_pillar_invocations,
                report.elapsed_ms
            );
            println!("\n--- 8-TOPOLOGY ABLATION MATRIX (Core / All incl. Stress Probes) ---");
            println!(
                "{:<24} | {:>9} | {:>9} | {:>7} | {:>7} | {:>7} | {:>7}",
                "Topology", "Core Acc", "All Acc", "Prec", "Rec", "Spec", "F1"
            );
            for row in &report.ablation_matrix {
                println!(
                    "{:<24} | {:>8.1}% | {:>8.1}% | {:>6.1}% | {:>6.1}% | {:>6.1}% | {:>6.1}%",
                    row.mode_label,
                    row.core_metrics.accuracy_pct,
                    row.all_cases_metrics.accuracy_pct,
                    row.core_metrics.precision_pct,
                    row.core_metrics.recall_pct,
                    row.core_metrics.specificity_pct,
                    row.core_metrics.f1_pct
                );
            }

            let r = &report.redundancy;
            println!("\n--- REDUNDANCY vs ORTHOGONALITY vs BLIND SPOTS ---");
            println!(
                "Positive defects: {} | >=2 Pillars (True Redundancy): {} ({:.1}%) | 1 Pillar (Orthogonal): {} ({:.1}%) | Missed (Blind Spots): {} ({:.1}%)",
                r.total_positive_defects,
                r.caught_by_two_or_more,
                r.true_redundancy_pct,
                r.caught_by_exactly_one,
                r.orthogonal_only_pct,
                r.missed_by_all_three,
                r.blind_spot_pct
            );
            println!(
                "Single-Layer Removal Drops (Core Acc): -CF {:+.1}pp | -SP {:+.1}pp | -CS {:+.1}pp",
                -r.drop_without_cf_pct, -r.drop_without_sp_pct, -r.drop_without_cs_pct
            );
            if !r.documented_blind_spots.is_empty() {
                println!("\n--- DOCUMENTED BLIND SPOTS / STRESS FINDINGS ---");
                for b in &r.documented_blind_spots {
                    println!("  [!] {b}");
                }
            }

            println!("\n--- PER-SUITE SUMMARY ---");
            for s in &report.suites {
                println!(
                    "{:<46} | N={:<2} | CF {:>5.1}% | SP {:>5.1}% | CS {:>5.1}% | Triad Core {:>5.1}% (All {:>5.1}%)",
                    s.title,
                    s.case_count,
                    s.cf_metrics.accuracy_pct,
                    s.sp_metrics.accuracy_pct,
                    s.cs_metrics.accuracy_pct,
                    s.triad_core_metrics.accuracy_pct,
                    s.triad_all_metrics.accuracy_pct
                );
            }
            println!("\nSaved receipt: {}", latest_path.display());
        }
        Commands::Assay {
            mode,
            prompt,
            prior_claim,
            code_file,
            repo_path,
            pr_metadata,
            spec_file,
            reality_level,
            autopoison,
        } => {
            let parsed_mode = TriadMode::from_key(&mode)
                .ok_or_else(|| anyhow!("invalid --mode '{mode}'"))?;
            let (code, file_path) = if let Some(ref cf) = code_file {
                (
                    Some(std::fs::read_to_string(cf)?),
                    Some(cf.display().to_string()),
                )
            } else {
                (None, None)
            };
            let spec_text = if let Some(ref sf) = spec_file {
                Some(std::fs::read_to_string(sf)?)
            } else {
                None
            };
            let req = AssayRequest {
                label: "CLI Assay".to_string(),
                mode: parsed_mode,
                prompt,
                prior_claim,
                code,
                file_path,
                pr_metadata,
                spec_text,
                repo_path,
                reality_level,
                run_autopoison: autopoison,
                ..AssayRequest::default()
            };
            let receipt = run_standalone_assay(&paths, &req).await?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Commands::Mcp => {
            serve_mcp_stdio(paths, data_dir).await?;
        }
    }

    Ok(())
}
