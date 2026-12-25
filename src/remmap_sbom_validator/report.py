"""Output formatters (human text table + NTIA score, JSON, SARIF 2.1.0)."""

from __future__ import annotations

import json
from typing import Any

from remmap_sbom_validator import __version__
from remmap_sbom_validator.engine import ValidationResult
from remmap_sbom_validator.rules import RULES, RULES_BY_ID, SARIF_LEVEL, SEVERITY_ORDER


def format_text(result: ValidationResult) -> str:
    lines: list[str] = []
    counts = result.count_by_severity()
    lines.append(
        f"remmap-sbom-validator {__version__} — validated {len(result.reports)} SBOM(s), "
        f"{len(result.findings)} finding(s), avg NTIA score: {result.average_ntia_score:.1f}%"
    )
    lines.append(
        "Summary: "
        + ", ".join(f"{sev}={counts.get(sev, 0)}" for sev in ("critical", "high", "medium", "low", "info"))
    )
    for rep in result.reports:
        lines.append(
            f"  - {rep.file} [{rep.sbom_format} {rep.spec_version}] "
            f"components={rep.component_count} ntia_score={rep.ntia_score:.1f}% findings={len(rep.findings)}"
        )

    if not result.findings:
        lines.append("PASS: No SBOM validation findings detected.")
        return "\n".join(lines)

    lines.append("")
    header = f"{'SEVERITY':<9} {'RULE':<8} {'COMPONENT':<24} MESSAGE"
    lines.append(header)
    lines.append("-" * max(len(header), 84))
    for f in result.findings:
        comp = f.component if len(f.component) <= 24 else f.component[:21] + "..."
        lines.append(f"{f.severity.upper():<9} {f.rule_id:<8} {comp:<24} {f.message}")
    return "\n".join(lines)


def format_json(result: ValidationResult) -> str:
    payload: dict[str, Any] = {
        "tool": "remmap-sbom-validator",
        "version": __version__,
        "summary": {
            "files_validated": len(result.reports),
            "average_ntia_score": result.average_ntia_score,
            "total_findings": len(result.findings),
            "by_severity": result.count_by_severity(),
        },
        "files": [
            {
                "file": r.file,
                "format": r.sbom_format,
                "spec_version": r.spec_version,
                "component_count": r.component_count,
                "ntia_score": r.ntia_score,
                "ntia_breakdown": r.ntia_breakdown,
                "finding_count": len(r.findings),
            }
            for r in result.reports
        ],
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(result: ValidationResult) -> str:
    sarif_rules = []
    for r in RULES:
        sarif_rules.append(
            {
                "id": r.id,
                "name": r.id,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {"text": f"{r.remediation} ({r.reference})"},
                "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                "properties": {
                    "tags": ["security", "sbom", "supply-chain", r.category],
                    "security-severity": {
                        "critical": "9.0",
                        "high": "7.5",
                        "medium": "5.0",
                        "low": "3.0",
                        "info": "1.0",
                    }[r.severity],
                },
            }
        )

    sarif_results = []
    for f in result.findings:
        rule = RULES_BY_ID[f.rule_id]
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"[{f.component}] {f.message} Remediation: {rule.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-sbom-validator",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-sbom-validator",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def format_rules_table() -> str:
    lines = [
        f"{'RULE':<9} {'SEVERITY':<9} {'CATEGORY':<13} {'REFERENCE':<34} TITLE",
        "-" * 110,
    ]
    for r in RULES:
        lines.append(
            f"{r.id:<9} {r.severity.upper():<9} {r.category:<13} {r.reference:<34} {r.title}"
        )
    return "\n".join(lines)


def should_fail(result: ValidationResult, fail_on: str, ntia_min_score: float | None = None) -> bool:
    if ntia_min_score is not None:
        if any(r.ntia_score < ntia_min_score for r in result.reports):
            return True
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in result.findings)
