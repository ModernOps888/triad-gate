# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` (`main`) | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Use **GitHub Private Vulnerability Reporting** to submit a confidential report directly to the maintainer:

- **Private Advisory Submission**: https://github.com/ModernOps888/triad-gate/security/advisories/new

Include reproduction steps, affected component (`src/mcp_server.rs`, `:7800` local Control Plane HTTP UI, pillar adapters, or sandboxed `rustc` falsification probe), and impact scope. Reports are acknowledged within 72 hours.

## Security Boundaries & Design Invariants

- **Zero Unsafe Rust**: Triad Gate enforces `#![forbid(unsafe_code)]` across the crate.
- **Loopback Control Plane**: The `:7800` local Control Plane UI is designed for loopback workstation inspection (`127.0.0.1`). Do not expose `:7800` directly to untrusted networks without TLS and authentication.
- **Fail-Closed Provenance Arbitration**: Composite arbitration enforces `BLOCK > REVISE > HUMAN_REVIEW > PASS` across enabled verification pillars (`ChronoFact`, `Project SPINE`, and `Custodian Seal`) over public MCP JSON-RPC 2.0 `stdio` and CLI boundaries.
