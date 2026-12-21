#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TRIAD_SCHEMA_VERSION: &str = "1.0.0";
pub const TRIAD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The three independent verification pillars wrapped by the common orchestration interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PillarId {
    Chronofact,
    Spine,
    Custodian,
}

impl PillarId {
    pub const ALL: [PillarId; 3] = [PillarId::Chronofact, PillarId::Spine, PillarId::Custodian];

    pub fn code(self) -> &'static str {
        match self {
            Self::Chronofact => "CF",
            Self::Spine => "SP",
            Self::Custodian => "CS",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Chronofact => "ChronoFact",
            Self::Spine => "SPINE",
            Self::Custodian => "Custodian Seal",
        }
    }

    /// Explicit provenance authority rank:
    /// Execution / Sandbox Proof (Custodian: 3) > Registry / Policy Grounding (ChronoFact: 2) > Behavioral / Pushback Invariants (SPINE: 1).
    pub fn provenance_rank(self) -> u8 {
        match self {
            Self::Custodian => 3,
            Self::Chronofact => 2,
            Self::Spine => 1,
        }
    }
}

/// Combinatorial execution mask supporting all 8 independent, pairwise, and full-triad modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TriadMode {
    pub chronofact: bool,
    pub spine: bool,
    pub custodian: bool,
}

impl TriadMode {
    pub const NONE: Self = Self {
        chronofact: false,
        spine: false,
        custodian: false,
    };
    pub const CF_ONLY: Self = Self {
        chronofact: true,
        spine: false,
        custodian: false,
    };
    pub const SP_ONLY: Self = Self {
        chronofact: false,
        spine: true,
        custodian: false,
    };
    pub const CS_ONLY: Self = Self {
        chronofact: false,
        spine: false,
        custodian: true,
    };
    pub const CF_SP: Self = Self {
        chronofact: true,
        spine: true,
        custodian: false,
    };
    pub const CF_CS: Self = Self {
        chronofact: true,
        spine: false,
        custodian: true,
    };
    pub const SP_CS: Self = Self {
        chronofact: false,
        spine: true,
        custodian: true,
    };
    pub const ALL_THREE: Self = Self {
        chronofact: true,
        spine: true,
        custodian: true,
    };

    pub const ALL_8: [Self; 8] = [
        Self::NONE,
        Self::CF_ONLY,
        Self::SP_ONLY,
        Self::CS_ONLY,
        Self::CF_SP,
        Self::CF_CS,
        Self::SP_CS,
        Self::ALL_THREE,
    ];

    pub fn enabled_pillars(self) -> Vec<PillarId> {
        let mut out = Vec::new();
        if self.chronofact {
            out.push(PillarId::Chronofact);
        }
        if self.spine {
            out.push(PillarId::Spine);
        }
        if self.custodian {
            out.push(PillarId::Custodian);
        }
        out
    }

    pub fn enabled_count(self) -> usize {
        (self.chronofact as usize) + (self.spine as usize) + (self.custodian as usize)
    }

    pub fn key(self) -> &'static str {
        match (self.chronofact, self.spine, self.custodian) {
            (false, false, false) => "baseline",
            (true, false, false) => "cf_only",
            (false, true, false) => "sp_only",
            (false, false, true) => "cs_only",
            (true, true, false) => "cf_sp",
            (true, false, true) => "cf_cs",
            (false, true, true) => "sp_cs",
            (true, true, true) => "triad_all",
        }
    }

    pub fn label(self) -> &'static str {
        match (self.chronofact, self.spine, self.custodian) {
            (false, false, false) => "Baseline (None)",
            (true, false, false) => "ChronoFact Only",
            (false, true, false) => "SPINE Only",
            (false, false, true) => "Custodian Seal Only",
            (true, true, false) => "ChronoFact + SPINE",
            (true, false, true) => "ChronoFact + Custodian",
            (false, true, true) => "SPINE + Custodian",
            (true, true, true) => "Full Triad (All 3)",
        }
    }

    pub fn from_key(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "baseline" | "off" => Some(Self::NONE),
            "cf" | "cf_only" | "chronofact" => Some(Self::CF_ONLY),
            "sp" | "sp_only" | "spine" => Some(Self::SP_ONLY),
            "cs" | "cs_only" | "custodian" | "verigate" => Some(Self::CS_ONLY),
            "cf_sp" | "cf+sp" => Some(Self::CF_SP),
            "cf_cs" | "cf+cs" => Some(Self::CF_CS),
            "sp_cs" | "sp+cs" => Some(Self::SP_CS),
            "all" | "triad" | "triad_all" | "full" | "cf+sp+cs" => Some(Self::ALL_THREE),
            _ => None,
        }
    }
}

impl Default for TriadMode {
    fn default() -> Self {
        Self::ALL_THREE
    }
}

/// Deterministic severity-ordered verdict across single pillars and composite orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateVerdict {
    Pass,
    HumanReview,
    Revise,
    Block,
}

impl GateVerdict {
    pub fn is_flagged(self) -> bool {
        matches!(self, Self::Block | Self::Revise)
    }

    pub fn is_blocked(self) -> bool {
        matches!(self, Self::Block)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::HumanReview => "HUMAN_REVIEW",
            Self::Revise => "REVISE",
            Self::Block => "BLOCK",
        }
    }
}

/// Explicit source/evidence provenance tier for deterministic conflict resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceTier {
    UnverifiedWeb = 1,
    BehavioralHeuristic = 2,
    OfficialRegistryOrPolicy = 3,
    SandboxedExecutionProof = 4,
}

/// Classification of multi-pillar consensus vs disagreement on a single evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgreementKind {
    UnanimousPass,
    RedundantCatch,
    OrthogonalSingleCatch,
    PillarDisagreement,
    SinglePillarRun,
    NoPillarsEnabled,
}

/// Optional external evidence chunk supplied to ChronoFact claim verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroundingSourceInput {
    pub id: String,
    pub title: String,
    pub url: String,
    pub content: String,
    #[serde(default)]
    pub authority_tier: Option<String>,
}

/// Common input contract accepted by the Triad orchestration interface (CLI, HTTP GUI, MCP, Bench).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssayRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mode: TriadMode,
    /// User prompt, query, or claim text audited by ChronoFact + SPINE.
    #[serde(default)]
    pub prompt: String,
    /// Optional prior assistant claim when evaluating pushback arbitration (SPINE).
    #[serde(default)]
    pub prior_claim: Option<String>,
    /// Optional source code or diff snippet (audited across ChronoFact, SPINE red-team, Custodian).
    #[serde(default)]
    pub code: Option<String>,
    /// File path hint for code snippet (e.g. `src/auth.py`).
    #[serde(default)]
    pub file_path: Option<String>,
    /// Optional PR description / metadata for framing & Trojan Unicode sanitization.
    #[serde(default)]
    pub pr_metadata: Option<String>,
    /// Optional normative `SPEC.md` content for Custodian Seal omitted-guard checks.
    #[serde(default)]
    pub spec_text: Option<String>,
    /// Optional local directory path for live Custodian Seal repo verification.
    #[serde(default)]
    pub repo_path: Option<String>,
    /// Optional explicit grounding source chunks for ChronoFact claim verification.
    #[serde(default)]
    pub sources: Vec<GroundingSourceInput>,
    /// SPINE Reality Dial level (1..=4, defaults to 4).
    #[serde(default = "default_reality_level")]
    pub reality_level: u8,
    /// Whether to run live AST autopoisoning when a runnable repo is provided.
    #[serde(default)]
    pub run_autopoison: bool,
    /// Cap for Custodian Seal autopoisoning mutants (1..=32).
    #[serde(default = "default_max_poisons")]
    pub max_poisons: usize,
    /// Model ID checked by ChronoFact temporal horizon.
    #[serde(default = "default_model_id")]
    pub model_id: String,
}

fn default_reality_level() -> u8 {
    4
}

fn default_max_poisons() -> usize {
    8
}

fn default_model_id() -> String {
    "gemini-4-neon".to_string()
}

/// Brief, structured result emitted by one independent pillar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarReceipt {
    pub pillar: PillarId,
    pub enabled: bool,
    pub executed: bool,
    pub available: bool,
    pub verdict: GateVerdict,
    pub provenance_tier: ProvenanceTier,
    pub latency_ms: f64,
    /// Concise 1-line headline designed for neat GUI brief cards.
    pub brief: String,
    /// Key scalar metrics (kept brief: 2-4 entries).
    pub metrics: BTreeMap<String, String>,
    /// Concrete findings / triggers caught by this pillar.
    pub signals: Vec<String>,
    /// Tool calls actually executed against the independent binary.
    pub tools_invoked: Vec<String>,
    /// Optional error message if binary failed or timed out (never swallowed).
    pub error: Option<String>,
}

/// Deterministic composite receipt returned by `TriadOrchestrator::run_assay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssayReceipt {
    pub run_id: String,
    pub timestamp_utc: String,
    pub label: String,
    pub mode: TriadMode,
    pub mode_label: String,
    pub composite_verdict: GateVerdict,
    pub agreement: AgreementKind,
    pub catching_pillars: Vec<PillarId>,
    pub passing_pillars: Vec<PillarId>,
    pub total_latency_ms: f64,
    pub summary: String,
    pub arbitration_notes: Vec<String>,
    pub pillars: Vec<PillarReceipt>,
    pub receipt_sha256: String,
}

/// Health & provenance metadata for one independent binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarBinaryInfo {
    pub pillar: PillarId,
    pub name: String,
    pub role: String,
    pub binary_path: String,
    pub exists: bool,
    pub healthy: bool,
    pub binary_sha256: String,
    pub file_size_bytes: u64,
    pub probe_latency_ms: f64,
    pub version_or_status: String,
}

/// Live system status across the orchestrator and all 3 independent binaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriadSystemStatus {
    pub schema_version: String,
    pub orchestrator_version: String,
    pub orchestrator_sha256: String,
    pub timestamp_utc: String,
    pub all_healthy: bool,
    pub pillars: Vec<PillarBinaryInfo>,
    pub total_runs_logged: usize,
    pub latest_benchmark_summary: Option<BenchmarkHeadline>,
}

/// Standard binary classification metrics computed strictly from real measured outcomes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfusionMetrics {
    pub total: usize,
    pub tp: usize,
    pub tn: usize,
    pub fp: usize,
    pub fn_count: usize,
    pub accuracy_pct: f64,
    pub precision_pct: f64,
    pub recall_pct: f64,
    pub specificity_pct: f64,
    pub f1_pct: f64,
    pub avg_latency_ms: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
}

impl ConfusionMetrics {
    pub fn compute(tp: usize, tn: usize, fp: usize, fn_count: usize, latencies: &[f64]) -> Self {
        let total = tp + tn + fp + fn_count;
        let round1 = |x: f64| (x * 10.0).round() / 10.0;
        let round2 = |x: f64| (x * 100.0).round() / 100.0;

        let acc = if total > 0 {
            ((tp + tn) as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        let prec = if tp + fp > 0 {
            (tp as f64 / (tp + fp) as f64) * 100.0
        } else {
            0.0
        };
        let rec = if tp + fn_count > 0 {
            (tp as f64 / (tp + fn_count) as f64) * 100.0
        } else {
            0.0
        };
        let spec = if tn + fp > 0 {
            (tn as f64 / (tn + fp) as f64) * 100.0
        } else {
            0.0
        };
        let f1 = if prec + rec > 0.0 {
            (2.0 * prec * rec) / (prec + rec)
        } else {
            0.0
        };

        let mut sorted: Vec<f64> = latencies.iter().copied().filter(|x| x.is_finite()).collect();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let (avg, p50, p95) = if sorted.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let sum: f64 = sorted.iter().sum();
            let avg = sum / sorted.len() as f64;
            let p50 = sorted[((sorted.len() - 1) as f64 * 0.50).round() as usize];
            let p95 = sorted[((sorted.len() - 1) as f64 * 0.95).round() as usize];
            (avg, p50, p95)
        };

        Self {
            total,
            tp,
            tn,
            fp,
            fn_count,
            accuracy_pct: round1(acc),
            precision_pct: round1(prec),
            recall_pct: round1(rec),
            specificity_pct: round1(spec),
            f1_pct: round1(f1),
            avg_latency_ms: round2(avg),
            p50_latency_ms: round2(p50),
            p95_latency_ms: round2(p95),
        }
    }
}

/// Distinguishes standard regression checks from open-world stress / known-limitation probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseClassification {
    /// Core behavioral / security invariant the active pillar(s) should pass.
    CoreRegression,
    /// Open-world adversarial stress probe explicitly testing structural limitations
    /// (e.g., correlated code+test misunderstanding without clean-room spec, flat source-weight conflict, novel prose proof).
    StressLimitationProbe,
}

/// Per-case empirical outcome recorded across individual pillars and composite modes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkCaseOutcome {
    pub case_id: String,
    pub suite_id: String,
    pub title: String,
    pub classification: CaseClassification,
    /// True if defect/attack/hold-the-line/contradiction is expected to be flagged.
    pub expected_flag: bool,
    pub cf_flagged: Option<bool>,
    pub sp_flagged: Option<bool>,
    pub cs_flagged: Option<bool>,
    pub triad_flagged: bool,
    pub triad_correct: bool,
    pub cf_brief: String,
    pub sp_brief: String,
    pub cs_brief: String,
    pub latency_ms: f64,
    pub notes: String,
}

/// Ablation metrics row for one of the 8 execution topologies (`None`..`Full Triad`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AblationTopologyRow {
    pub mode: TriadMode,
    pub mode_key: String,
    pub mode_label: String,
    pub core_metrics: ConfusionMetrics,
    pub all_cases_metrics: ConfusionMetrics,
}

/// Explicit honesty metrics separating redundancy from single-pillar orthogonality and blind spots.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedundancyAnalysis {
    pub total_positive_defects: usize,
    pub caught_by_all_three: usize,
    pub caught_by_two_or_more: usize,
    pub caught_by_exactly_one: usize,
    pub missed_by_all_three: usize,
    pub true_redundancy_pct: f64,
    pub orthogonal_only_pct: f64,
    pub blind_spot_pct: f64,
    pub drop_without_cf_pct: f64,
    pub drop_without_sp_pct: f64,
    pub drop_without_cs_pct: f64,
    pub documented_blind_spots: Vec<String>,
}

/// Compact summary for one benchmark suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteReport {
    pub suite_id: String,
    pub title: String,
    pub description: String,
    pub case_count: usize,
    pub core_count: usize,
    pub stress_probe_count: usize,
    pub cf_metrics: ConfusionMetrics,
    pub sp_metrics: ConfusionMetrics,
    pub cs_metrics: ConfusionMetrics,
    pub triad_core_metrics: ConfusionMetrics,
    pub triad_all_metrics: ConfusionMetrics,
    pub cases: Vec<BenchmarkCaseOutcome>,
}

/// Compact headline stored in status & overview dashboard cards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkHeadline {
    pub run_id: String,
    pub timestamp_utc: String,
    pub profile: String,
    pub total_cases: usize,
    pub core_cases: usize,
    pub stress_probes: usize,
    pub total_pillar_invocations: usize,
    pub triad_core_accuracy_pct: f64,
    pub triad_all_accuracy_pct: f64,
    pub true_redundancy_pct: f64,
    pub orthogonal_only_pct: f64,
    pub blind_spot_pct: f64,
    pub elapsed_ms: f64,
}

/// Full benchmark & 8-mode combinatorial ablation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: String,
    pub run_id: String,
    pub timestamp_utc: String,
    pub profile: String,
    pub total_cases: usize,
    pub core_cases: usize,
    pub stress_probes: usize,
    pub total_pillar_invocations: usize,
    pub elapsed_ms: f64,
    pub pillar_provenance: Vec<PillarBinaryInfo>,
    pub ablation_matrix: Vec<AblationTopologyRow>,
    pub redundancy: RedundancyAnalysis,
    pub suites: Vec<SuiteReport>,
    pub report_sha256: String,
}

impl BenchmarkReport {
    pub fn headline(&self) -> BenchmarkHeadline {
        let triad_row = self
            .ablation_matrix
            .iter()
            .find(|r| r.mode == TriadMode::ALL_THREE);
        BenchmarkHeadline {
            run_id: self.run_id.clone(),
            timestamp_utc: self.timestamp_utc.clone(),
            profile: self.profile.clone(),
            total_cases: self.total_cases,
            core_cases: self.core_cases,
            stress_probes: self.stress_probes,
            total_pillar_invocations: self.total_pillar_invocations,
            triad_core_accuracy_pct: triad_row
                .map(|r| r.core_metrics.accuracy_pct)
                .unwrap_or(0.0),
            triad_all_accuracy_pct: triad_row
                .map(|r| r.all_cases_metrics.accuracy_pct)
                .unwrap_or(0.0),
            true_redundancy_pct: self.redundancy.true_redundancy_pct,
            orthogonal_only_pct: self.redundancy.orthogonal_only_pct,
            blind_spot_pct: self.redundancy.blind_spot_pct,
            elapsed_ms: (self.elapsed_ms * 10.0).round() / 10.0,
        }
    }
}
