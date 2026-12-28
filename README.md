> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-sbom-validator` (SBM001-SBM007 & SBOM001-SBOM024, 31 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap sbom <path>` (module: `supply-chain`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-sbom-validator

[![CI](https://github.com/remmapai/remmap-sbom-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-sbom-validator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

Zero-dependency offline SBOM quality, **NTIA Minimum Elements**, **CISA 2025 baseline**, and supply-chain integrity validator for **CycloneDX** (JSON 1.4/1.5/1.6) and **SPDX** (JSON 2.2/2.3). Enforces 24 rules (`SBOM001`–`SBOM024`), computes a 0–100% NTIA completeness score, and exports human tables, JSON, and **SARIF 2.1.0**.

## Install

```bash
# PyPI
pip install remmap-sbom-validator

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-sbom-validator

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-sbom-validator
```

## Quickstart

```bash
# Validate a single SBOM and require >= 90% NTIA completeness
remmap-sbom-validator sbom.cdx.json --ntia-min-score 90 --fail-on high

# Validate a directory of SBOMs and output SARIF 2.1.0
remmap-sbom-validator sboms/ --format sarif --output sbom-validation.sarif

# JSON report with rule exclusions
remmap-sbom-validator sbom.spdx.json --format json --ignore SBOM022

# List all 24 rules
remmap-sbom-validator --rules
```

## GitHub Action

```yaml
- uses: remmapai/remmap-sbom-validator@v0.1.0
  with:
    path: "sbom.cdx.json"
    fail-on: "high"
    ntia-min-score: "90"
    sarif-file: "sbom-validation.sarif"
```

## Rules (`SBOM001`–`SBOM024`)

| Rule | Severity | Reference | Description |
| :--- | :--- | :--- | :--- |
| `SBOM001` | Critical | CycloneDX / SPDX | Missing or unsupported SBOM format or spec version |
| `SBOM002` | High | CISA 2025 | Missing document unique identifier (`serialNumber` / `documentNamespace`) |
| `SBOM003` | High | NTIA | Missing SBOM creation timestamp |
| `SBOM004` | Medium | NTIA | Invalid ISO-8601 / RFC 3339 creation timestamp |
| `SBOM005` | High | NTIA | Missing SBOM author or generation tool metadata |
| `SBOM006` | High | CISA 2025 | Missing primary subject / root component |
| `SBOM007` | High | NTIA | Empty component or package list |
| `SBOM008` | Critical | NTIA | Component missing required `name` |
| `SBOM009` | High | NTIA | Component missing required `version` |
| `SBOM010` | Medium | SLSA / CISA 2025 | Component uses unpinned or floating version (`latest`, `*`, `^`, `~`) |
| `SBOM011` | High | NTIA | Component missing unique identifier (`purl` / `cpe`) |
| `SBOM012` | Medium | PURL Spec | Malformed Package URL (`purl`) |
| `SBOM013` | Medium | NIST CPE 2.3 | Malformed CPE 2.3 identifier |
| `SBOM014` | High | CISA 2025 | Component missing cryptographic hashes |
| `SBOM015` | Medium | CISA 2025 | Component provides only weak hashes (`MD5` / `SHA-1`) |
| `SBOM016` | Medium | CISA 2025 | Invalid cryptographic hash digest format or length |
| `SBOM017` | Medium | NTIA | Component missing supplier or originator metadata |
| `SBOM018` | High | NTIA | Missing dependency relationship graph |
| `SBOM019` | Medium | NTIA | Orphan component not connected to dependency graph |
| `SBOM020` | High | Graph Integrity | Broken dependency graph reference |
| `SBOM021` | Medium | CISA 2025 | Component missing license information |
| `SBOM022` | Low | SPDX | Incomplete license assertion (`NOASSERTION` or `NONE`) |
| `SBOM023` | Critical | Uniqueness | Duplicate component identifier (`bom-ref` / `SPDXID`) |
| `SBOM024` | Medium | CISA VEX | Incomplete vulnerability or VEX record |

## License

MIT — see [LICENSE](LICENSE). Built by [RemMap](https://remmap.com/tools).
