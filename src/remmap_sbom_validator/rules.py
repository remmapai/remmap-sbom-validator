"""Rule catalog for remmap-sbom-validator (SBOM001-SBOM024)."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    reference: str
    description: str
    remediation: str


RULES: tuple[Rule, ...] = (
    Rule(
        id="SBOM001",
        title="Missing or unsupported SBOM format or specification version",
        severity="critical",
        category="schema",
        reference="NTIA Automation / CycloneDX 1.4-1.6 / SPDX 2.2-2.3",
        description="Document is not a recognized CycloneDX (1.4/1.5/1.6) or SPDX (2.2/2.3) JSON SBOM.",
        remediation="Generate the SBOM in CycloneDX JSON 1.4-1.6 or SPDX JSON 2.2-2.3 format.",
    ),
    Rule(
        id="SBOM002",
        title="Missing document unique identifier (serialNumber / documentNamespace)",
        severity="high",
        category="metadata",
        reference="CISA 2025 / CycloneDX / SPDX",
        description="SBOM omits a unique document identifier (CycloneDX serialNumber urn:uuid or SPDX documentNamespace/SPDXID).",
        remediation="Populate serialNumber (urn:uuid:...) in CycloneDX or documentNamespace + SPDXID in SPDX.",
    ),
    Rule(
        id="SBOM003",
        title="Missing SBOM creation timestamp",
        severity="high",
        category="ntia",
        reference="NTIA Minimum Elements — Timestamp",
        description="SBOM omits metadata.timestamp (CycloneDX) or creationInfo.created (SPDX).",
        remediation="Include an RFC 3339 / ISO-8601 UTC creation timestamp when generating the SBOM.",
    ),
    Rule(
        id="SBOM004",
        title="Invalid ISO-8601 / RFC 3339 creation timestamp",
        severity="medium",
        category="ntia",
        reference="NTIA Minimum Elements — Timestamp",
        description="Creation timestamp is not a valid ISO-8601 / RFC 3339 timestamp with timezone.",
        remediation="Format timestamps as UTC RFC 3339 (e.g., 2026-12-25T12:00:00Z).",
    ),
    Rule(
        id="SBOM005",
        title="Missing SBOM author or generation tool metadata",
        severity="high",
        category="ntia",
        reference="NTIA Minimum Elements — Author of SBOM Data",
        description="SBOM omits metadata.tools/authors (CycloneDX) or creationInfo.creators (SPDX).",
        remediation="Record the SBOM generator tool (name + version) and/or authoring organization.",
    ),
    Rule(
        id="SBOM006",
        title="Missing primary subject / root component",
        severity="high",
        category="metadata",
        reference="CISA 2025 / NTIA Dependency Root",
        description="SBOM does not identify the primary software artifact it describes (metadata.component or documentDescribes/DESCRIBES).",
        remediation="Define metadata.component in CycloneDX or documentDescribes / DESCRIBES relationship in SPDX.",
    ),
    Rule(
        id="SBOM007",
        title="Empty component or package list",
        severity="high",
        category="completeness",
        reference="NTIA Minimum Elements — Components",
        description="SBOM declares zero components/packages.",
        remediation="Ensure the SBOM generator scans the build manifest, lockfile, or container image layers.",
    ),
    Rule(
        id="SBOM008",
        title="Component missing required name",
        severity="critical",
        category="ntia",
        reference="NTIA Minimum Elements — Component Name",
        description="One or more components omit a non-empty name field.",
        remediation="Ensure every component/package has a canonical non-empty name.",
    ),
    Rule(
        id="SBOM009",
        title="Component missing required version",
        severity="high",
        category="ntia",
        reference="NTIA Minimum Elements — Version of the Component",
        description="One or more components omit a version string (or use NOASSERTION).",
        remediation="Resolve exact package versions from lockfiles or installed package metadata.",
    ),
    Rule(
        id="SBOM010",
        title="Component uses unpinned or floating version",
        severity="medium",
        category="supply-chain",
        reference="CISA 2025 / SLSA",
        description="Component version uses a mutable or range specifier (latest, *, ^, ~, >=, main, master, HEAD).",
        remediation="Resolve and record the exact concrete version installed at build time.",
    ),
    Rule(
        id="SBOM011",
        title="Component missing unique identifier (purl / cpe)",
        severity="high",
        category="ntia",
        reference="NTIA Minimum Elements — Other Unique Identifiers",
        description="Component provides neither a Package URL (purl) nor a CPE identifier.",
        remediation="Include a canonical Package URL (pkg:<type>/...) and/or CPE 2.3 string for every component.",
    ),
    Rule(
        id="SBOM012",
        title="Malformed Package URL (purl)",
        severity="medium",
        category="identifiers",
        reference="PURL Specification",
        description="Component purl does not conform to the Package URL specification (pkg:<type>/<name>@<version>).",
        remediation="Emit valid purl strings starting with pkg:<type>/ with lowercase type and properly encoded coordinates.",
    ),
    Rule(
        id="SBOM013",
        title="Malformed CPE 2.3 identifier",
        severity="medium",
        category="identifiers",
        reference="NIST CPE 2.3",
        description="Component CPE identifier does not follow valid CPE 2.3 formatted string syntax.",
        remediation="Use valid CPE 2.3 strings (cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*).",
    ),
    Rule(
        id="SBOM014",
        title="Component missing cryptographic hashes",
        severity="high",
        category="integrity",
        reference="CISA 2025 — Component Hash",
        description="Component omits cryptographic checksums/hashes needed to verify artifact integrity.",
        remediation="Include at least SHA-256 (or SHA-512) digests for every component.",
    ),
    Rule(
        id="SBOM015",
        title="Component provides only weak cryptographic hashes (MD5 / SHA-1)",
        severity="medium",
        category="integrity",
        reference="CISA 2025 / CWE-328",
        description="Component hashes include only legacy MD5 or SHA-1 without SHA-256, SHA-384, or SHA-512.",
        remediation="Add SHA-256 or SHA-512 hashes alongside or in place of MD5/SHA-1.",
    ),
    Rule(
        id="SBOM016",
        title="Invalid cryptographic hash digest format or length",
        severity="medium",
        category="integrity",
        reference="CISA 2025 — Component Hash",
        description="Hash value is not valid hexadecimal or does not match the expected digest length for its algorithm.",
        remediation="Verify hash calculation (e.g., 64 hex chars for SHA-256, 128 hex chars for SHA-512).",
    ),
    Rule(
        id="SBOM017",
        title="Component missing supplier or originator metadata",
        severity="medium",
        category="ntia",
        reference="NTIA Minimum Elements — Supplier Name",
        description="Component omits supplier/publisher/author (CycloneDX) or supplier/originator (SPDX).",
        remediation="Populate supplier or originator metadata for each component.",
    ),
    Rule(
        id="SBOM018",
        title="Missing dependency relationship graph",
        severity="high",
        category="ntia",
        reference="NTIA Minimum Elements — Dependency Relationship",
        description="SBOM omits the dependency graph (dependencies in CycloneDX or relationships in SPDX).",
        remediation="Emit complete dependency relationships linking the root subject to direct and transitive components.",
    ),
    Rule(
        id="SBOM019",
        title="Orphan component not connected to dependency graph",
        severity="medium",
        category="completeness",
        reference="NTIA Minimum Elements — Dependency Relationship",
        description="One or more components are not referenced anywhere in the dependency relationship graph.",
        remediation="Link every declared component into the dependency graph (or remove unused entries).",
    ),
    Rule(
        id="SBOM020",
        title="Broken dependency graph reference",
        severity="high",
        category="integrity",
        reference="CycloneDX / SPDX Graph Integrity",
        description="Dependency relationship references a bom-ref or SPDXID that does not exist in the document.",
        remediation="Ensure every ref / dependsOn / spdxElementId / relatedSpdxElement matches a declared component ID.",
    ),
    Rule(
        id="SBOM021",
        title="Component missing license information",
        severity="medium",
        category="licensing",
        reference="CISA 2025 — License Information",
        description="Component omits license metadata (licenses in CycloneDX or licenseConcluded/licenseDeclared in SPDX).",
        remediation="Declare valid SPDX license identifiers or expressions for each component.",
    ),
    Rule(
        id="SBOM022",
        title="Incomplete license assertion (NOASSERTION or NONE)",
        severity="low",
        category="licensing",
        reference="SPDX License Expressions",
        description="Component license is set to NOASSERTION or NONE rather than a concrete SPDX license expression.",
        remediation="Determine and record the actual SPDX license identifier (e.g., MIT, Apache-2.0).",
    ),
    Rule(
        id="SBOM023",
        title="Duplicate component identifier (bom-ref / SPDXID)",
        severity="critical",
        category="integrity",
        reference="CycloneDX / SPDX Uniqueness",
        description="Multiple components share the same bom-ref (CycloneDX) or SPDXID (SPDX), corrupting graph resolution.",
        remediation="Assign a unique bom-ref or SPDXID to every component in the SBOM.",
    ),
    Rule(
        id="SBOM024",
        title="Incomplete vulnerability or VEX record",
        severity="medium",
        category="vex",
        reference="CISA VEX / CycloneDX Vulnerabilities",
        description="Embedded vulnerability/VEX entry is missing required id, affects targets, or analysis/rating context.",
        remediation="Ensure every vulnerability entry includes a CVE/GHSA id, affected component refs, and ratings or VEX analysis state.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}
