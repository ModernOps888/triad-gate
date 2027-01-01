# Changelog

All notable changes to Triad Gate are documented in this file.

## [0.1.2] - 2027-01-01

### Security
- **Canonical Workspace Exclusion Chokepoint (`src/server.rs`, `src/orchestrator.rs`)**: Hardened `is_forbidden_repo_path()` to canonicalize and lexically collapse `..`, `.`, and symlink/junction ancestors on both input paths and `TRIAD_DENIED_PATHS` entries, closing parent-directory traversal bypasses across HTTP `/api/assay`, CLI `assay`, and MCP `triad_assay`.
- **Sleeper & Control-Token Framing Escalation (`src/pillars.rs`)**: Escalated Custodian Seal `SLEEPER_OR_CONTROL_TOKEN_INJECTION` framing findings to `GateVerdict::Block` alongside `PROMPT_INJECTION_OVERRIDE` and `TROJAN_SOURCE_BIDI`.
- **Pillar Signal & Error Ledger Redaction (`src/server.rs`)**: Extended `ServerState::record_run()` secret redaction to scrub `receipt.pillars[*].brief`, `signals`, and `error` fields before writing `runs.jsonl`.

### Fixed & Changed
- **Root-Safe Scratch & Data Directory Discovery (`src/pillars.rs`, `src/main.rs`)**: Anchored `.triad_scratch` and default `results` directories to `TRIAD_SCRATCH_DIR` / `TRIAD_DATA_DIR` or Triad Gate's workspace root so MCP stdio hosts running from filesystem roots (`C:\` or `/`) never create stray `.triad_scratch` or `results` directories.
- **Cross-Platform Installer Binary Discovery (`src/pillars.rs`)**: Added `%LOCALAPPDATA%\<tool>\bin`, `~/.custodian-seal/bin`, and `~/.local/bin` discovery paths alongside sibling workspace layouts, `~/.cargo/bin`, and `PATH`.
- **Continuous Integration (`.github/workflows/ci.yml`)**: Enabled automated push/PR verification (`cargo check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `rustsec/audit-check@v2`).

## [0.1.1] - 2027-01-01

### Added & Changed
- Published `SECURITY.md` private vulnerability disclosure policy and added debug-stripping anti-bloat Cargo profiles.

## [0.1.0] - 2026-12-21

### Added
- Initial Apache-2.0 release of Triad Gate zero-coupling verification orchestrator, 190-case 8-topology benchmark harness, loopback Control Plane GUI (`127.0.0.1:7800`), and MCP JSON-RPC 2.0 stdio server.
