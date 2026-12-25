---
name: remmap-sbom-validator
description: Validate CycloneDX (1.4-1.6) and SPDX (2.2-2.3) JSON SBOMs offline against NTIA Minimum Elements, CISA 2025 baseline, and 24 supply-chain integrity rules (SBOM001-SBOM024).
---

# remmap-sbom-validator

Zero-dependency Python 3.10+ offline SBOM quality, NTIA Minimum Elements scoring, and CISA 2025 integrity validator.

## When to use

- Auditing CycloneDX JSON (`1.4`, `1.5`, `1.6`) or SPDX JSON (`2.2`, `2.3`) SBOMs before releasing software or submitting compliance artifacts.
- Scoring NTIA Minimum Elements completeness (`0-100%`) and gating CI/CD with `--ntia-min-score`.
- Catching missing or malformed `purl`/`cpe` identifiers, missing/weak cryptographic hashes, unpinned versions, broken dependency graphs, orphan components, duplicate IDs, and incomplete VEX records.
- Exporting SARIF 2.1.0 findings to GitHub Code Scanning.

## Commands

```bash
remmap-sbom-validator sbom.cdx.json --ntia-min-score 90 --fail-on high
remmap-sbom-validator sboms/ --format json
remmap-sbom-validator sboms/ --format sarif --output sbom-report.sarif
remmap-sbom-validator --rules
```
