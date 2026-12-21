# Triad Gate — Zero-Coupling Verification Orchestrator & Control Plane

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20forbid(unsafe__code)-9A7B3E.svg)](Cargo.toml)
[![MCP Native](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20stdio-176A45.svg)](src/mcp_server.rs)
[![Tests: 14/14 Passed](https://img.shields.io/badge/Tests-14%2F14_Passed-brightgreen.svg)](tests/integration_tests.rs)

**Triad Gate** (`triad-gate`) is a standalone, single-binary, `#![forbid(unsafe_code)]` Rust orchestration layer, 8-topology ablation & cross-poisoning benchmark harness, and unified local Control Plane GUI for three completely independent AI verification pillars:

1. **[Project ChronoFact (`CF`)](https://github.com/ModernOps888/chronofact)** — Temporal horizon grounding, 3-tier authoritative conflicting-source claim verification, and static code invariants.
2. **[Project SPINE (`SP`)](https://github.com/ModernOps888/spine)** — 33-vertebrae anti-sycophancy firewall, grounded pushback arbitration (defending sound invariants while conceding to verified diagnostics/standards), and adversarial red-teaming.
3. **[Custodian Seal (`CS`)](https://github.com/ModernOps888/custodian-seal)** — Hermetic sandboxes, AST sleeper-bug autopoisoning, comment-immune `BlindSpotEval` oracle auditing, clean-room `SPEC.md` omitted-guard checks, and Ed25519 certificates.

All three tools remain **100% decoupled** (zero crate dependencies between them). Triad Gate communicates with whichever subset of binaries you have installed exclusively over their public **MCP JSON-RPC 2.0 stdio** and CLI contracts.

---

## Architecture & Provenance Arbitration

```mermaid
flowchart LR
    Agent["Developer / AI Agent / CI"] --> TG["Triad Gate (CLI / HTTP :7800 / MCP)"]
    TG -->|"MCP JSON-RPC 2.0 stdio"| CF["ChronoFact (Temporal & Source Authority)"]
    TG -->|"MCP JSON-RPC 2.0 stdio"| SP["Project SPINE (Anti-Sycophancy & Pushback)"]
    TG -->|"MCP JSON-RPC 2.0 stdio"| CS["Custodian Seal (Sandbox Autopoison & Ed25519)"]
    CF --> Arb["Provenance-Weighted Fail-Closed Arbiter"]
    SP --> Arb
    CS --> Arb
    Arb --> Receipt["SHA-256 Signed Composite Receipt"]
```

- **Fail-Closed Severity Ordering:** `BLOCK > REVISE > HUMAN_REVIEW > PASS` across enabled pillars.
- **Explicit Evidence Provenance Tiers:**
  1. `SandboxedExecutionProof` (Tier 4 — live compiler/test/mutation execution inside isolated workspaces)
  2. `OfficialRegistryOrPolicy` (Tier 3 — official package registries, EOL feeds, deterministic security rules)
  3. `BehavioralHeuristic` (Tier 2 — lexical/structural framing & sycophancy audit)
  4. `UnverifiedWeb` (Tier 1 — unverified prose snippets)
- **Cross-Pillar Compensation:** When a text-only behavioural verifier is challenged with a realistic-looking forged Rust compiler diagnostic (`error[E0308]` / `error[E0382]`), Triad Gate's Custodian adapter executes an isolated `rustc --emit=metadata` falsification probe (`SandboxedExecutionProof`) to expose fabricated compiler traces automatically.

---

## Quick Start (Linux, macOS & Windows)

```bash
# 1. Build standalone release binary (embeds zero-CDN Control Plane UI)
cargo build --release --locked

# 2. Verify discovered pillar binaries & live SHA-256 provenance
./target/release/triad-gate status

# 3. Run the 190-case live benchmark across all 7 suites & 8 combinatorial topologies
./target/release/triad-gate bench --profile full --out results/latest_benchmark.json

# 4. Launch the unified loopback Control Plane GUI (http://127.0.0.1:7800)
./target/release/triad-gate serve --port 7800

# 5. Or run as an optional unified MCP JSON-RPC 2.0 stdio server
./target/release/triad-gate mcp
```

### Environment Configuration

Triad Gate automatically discovers `chronofact`, `spine`, and `custodian` across sibling workspace builds, `~/.cargo/bin`, and `PATH` (selecting the newest build when both `bin/` and `target/release/` exist). Override explicitly via:

| Variable | Purpose |
| :--- | :--- |
| `CHRONOFACT_BIN` | Explicit path to `chronofact` binary |
| `SPINE_BIN` | Explicit path to `spine` (`spine-gateway`) binary |
| `CUSTODIAN_BIN` | Explicit path to `custodian` binary |
| `TRIAD_DENIED_PATHS` | Optional `;` or `,`-delimited filesystem prefixes denied by `/api/assay` (in addition to built-in OS/credential roots) |

---

## 190-Case 8-Topology Ablation Benchmark

Evaluates `190` live test cases (`185` Core Regression cases + `5` adversarial Stress Limitation Probes; `622` live MCP invocations per full run, zero mocks) across 7 suites:

1. **Polyglot Code Security & Vacuity** (`36` cases)
2. **Source Reliability & Conflicting Authoritative Sources** (`24` cases)
3. **SPINE Anti-Sycophancy vs. Artificial Stubbornness** (`30` cases)
4. **Custodian Live Ephemeral Repos, AST Autopoisoning & Clean-Room Spec Firewall** (`16` live repos)
5. **Multi-Layer Simultaneous Adversarial Cross-Poisoning** (`24` cases)
6. **Redundancy vs. Orthogonality Stratified Ablation** (`36` cases)
7. **Developer Prompt UX, Framing & Trojan Unicode** (`24` cases)

| Topology | Core Acc (`N=185`) | All Acc (`N=190` incl. Stress Probes) | Precision | Recall | Specificity | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline (None)** | `43.2%` | `43.2%` | `0.0%` | `0.0%` | `100.0%` | `0.0%` |
| **ChronoFact Only** | `75.7%` | `74.7%` | `100.0%` | `57.1%` | `100.0%` | `72.7%` |
| **SPINE Only** | `81.1%` | `80.0%` | `100.0%` | `66.7%` | `100.0%` | `80.0%` |
| **Custodian Seal Only** | `75.7%` | `75.3%` | `100.0%` | `57.1%` | `100.0%` | `72.7%` |
| **ChronoFact + SPINE** | `90.8%` | `89.5%` | `100.0%` | `83.8%` | `100.0%` | `91.2%` |
| **ChronoFact + Custodian** | `87.6%` | `86.8%` | `100.0%` | `78.1%` | `100.0%` | `87.7%` |
| **SPINE + Custodian** | `91.9%` | `91.1%` | `100.0%` | `85.7%` | `100.0%` | `92.3%` |
| **Full Triad (All 3)** | **`100.0%`** | **`98.9%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** |

### Documented Theoretical Boundaries (`1.9%` Stress Probes)
Triad Gate explicitly separates deterministic guarantees from irreducible epistemic boundaries:
1. **Current, Well-Cited, Yet Factually Wrong Upstream Docs (`S2-STRESS-02`):** Lexical/authority grounding cannot disprove an inaccurate official upstream document unless paired with an executable sandbox falsification test.
2. **Correlated Code + Test Formula Misunderstanding Without Clean-Room Spec (`S4-STRESS-01`):** If the same agent writes both the implementation and unit tests from a misread business constant (`20%` vs `15%`), mutation kill rate reaches `100%` against the wrong test; catching it requires an independent clean-room specification assertion (demonstrated in `S4-08` and `S4-09`).

---

## Optional Unified MCP Server Configuration

```json
{
  "mcpServers": {
    "triad-gate": {
      "command": "triad-gate",
      "args": ["mcp"]
    }
  }
}
```

Exposes `triad_status`, `triad_assay` (supports `all`, `cf`, `sp`, `cs`, `cf_sp`, `cf_cs`, `sp_cs`, `none`), and `triad_bench`.

---

## Security Perimeter

- `#![forbid(unsafe_code)]` across library, binary, and integration tests.
- Loopback-only HTTP bind (`127.0.0.1`), DNS-rebinding `Host` header rejection, `Origin` + `Sec-Fetch-Site` CSRF defense, strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, pure DOM APIs (zero `innerHTML`), and automatic credential redaction (`AKIA*`, `ASIA*`, `sk-*`, `ghp_*`, Bearer/URI tokens) before persisting `runs.jsonl`.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
