"""Core offline SBOM validator for CycloneDX (1.4-1.6) and SPDX (2.2-2.3) JSON."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from remmap_sbom_validator.rules import RULES_BY_ID, SEVERITY_ORDER

SUPPORTED_CDX_VERSIONS = {"1.4", "1.5", "1.6"}
SUPPORTED_SPDX_VERSIONS = {"SPDX-2.2", "SPDX-2.3"}

FLOATING_VERSION_RE = re.compile(
    r"^(?:latest|\*|x|X|main|master|head|dev|nightly|canary|[\^~><=].*|.*\*.*)$",
    re.IGNORECASE,
)

PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+_-]*/[^\s]+$")
CPE23_RE = re.compile(r"^cpe:2\.3:[aho\*\-]:[^:]+:[^:]+:[^:]+(?::[^:]*){7}$")

HASH_HEX_LENGTHS = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA1": 40,
    "SHA-256": 64,
    "SHA256": 64,
    "SHA-384": 96,
    "SHA384": 96,
    "SHA-512": 128,
    "SHA512": 128,
    "SHA3-256": 64,
    "SHA3-384": 96,
    "SHA3-512": 128,
    "BLAKE2B-256": 64,
    "BLAKE2B-384": 96,
    "BLAKE2B-512": 128,
    "BLAKE3": 64,
}

STRONG_HASH_ALGOS = {
    "SHA-256",
    "SHA256",
    "SHA-384",
    "SHA384",
    "SHA-512",
    "SHA512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "BLAKE2B-256",
    "BLAKE2B-384",
    "BLAKE2B-512",
    "BLAKE3",
}

WEAK_HASH_ALGOS = {"MD5", "SHA-1", "SHA1"}
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


@dataclass
class Finding:
    rule_id: str
    file: str
    component: str
    message: str
    severity: str = ""
    title: str = ""
    reference: str = ""
    remediation: str = ""

    def __post_init__(self) -> None:
        rule = RULES_BY_ID[self.rule_id]
        if not self.severity:
            self.severity = rule.severity
        if not self.title:
            self.title = rule.title
        if not self.reference:
            self.reference = rule.reference
        if not self.remediation:
            self.remediation = rule.remediation

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "component": self.component,
            "message": self.message,
            "reference": self.reference,
            "remediation": self.remediation,
        }


@dataclass
class FileReport:
    file: str
    sbom_format: str
    spec_version: str
    component_count: int
    ntia_score: float
    ntia_breakdown: dict[str, float] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


@dataclass
class ValidationResult:
    reports: list[FileReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def count_by_severity(self) -> dict[str, int]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    @property
    def average_ntia_score(self) -> float:
        if not self.reports:
            return 0.0
        return round(sum(r.ntia_score for r in self.reports) / len(self.reports), 1)


def _is_valid_iso8601(ts: str) -> bool:
    s = ts.strip()
    if "T" not in s and "t" not in s:
        return False
    if not (s.endswith("Z") or s.endswith("z") or re.search(r"[+-]\d{2}:\d{2}$", s)):
        return False
    try:
        datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
        return True
    except ValueError:
        return False


def _is_nonempty(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip()) and val.strip().upper() not in ("NOASSERTION", "NONE")
    return True


def _validate_hashes(
    hashes: list[tuple[str, str]],
    file_path: str,
    comp_label: str,
    findings: list[Finding],
) -> bool:
    """Validate component hashes; returns True if at least one valid strong hash exists."""
    if not hashes:
        findings.append(
            Finding(
                rule_id="SBOM014",
                file=file_path,
                component=comp_label,
                message=f"Component '{comp_label}' has no cryptographic hashes.",
            )
        )
        return False

    has_strong = False
    has_weak = False
    for alg_raw, digest_raw in hashes:
        alg = str(alg_raw).strip().upper()
        digest = str(digest_raw).strip()
        expected_len = HASH_HEX_LENGTHS.get(alg)
        if expected_len is not None:
            if len(digest) != expected_len or not HEX_RE.match(digest):
                findings.append(
                    Finding(
                        rule_id="SBOM016",
                        file=file_path,
                        component=comp_label,
                        message=f"Component '{comp_label}' has invalid {alg} hash digest (expected {expected_len} hex chars).",
                    )
                )
        if alg in STRONG_HASH_ALGOS:
            has_strong = True
        elif alg in WEAK_HASH_ALGOS:
            has_weak = True

    if has_weak and not has_strong:
        findings.append(
            Finding(
                rule_id="SBOM015",
                file=file_path,
                component=comp_label,
                message=f"Component '{comp_label}' only provides weak hash algorithm(s) (MD5/SHA-1); add SHA-256 or SHA-512.",
            )
        )
    return has_strong


def _compute_ntia_score(
    *,
    format_valid: bool,
    has_doc_id: bool,
    has_timestamp_valid: bool,
    has_author_or_tool: bool,
    has_root: bool,
    total_components: int,
    with_name_version: int,
    with_unique_id: int,
    with_supplier: int,
    has_dep_graph: bool,
    connected_components: int,
    with_strong_hash: int,
    with_license: int,
) -> tuple[float, dict[str, float]]:
    denom = max(1, total_components)
    comp_ratio = (lambda n: (n / denom) if total_components > 0 else 0.0)

    breakdown = {
        "spec_and_identity": round(
            (5.0 if format_valid else 0.0) + (5.0 if has_doc_id else 0.0), 1
        ),
        "author_and_timestamp": round(
            (7.5 if has_author_or_tool else 0.0) + (7.5 if has_timestamp_valid else 0.0), 1
        ),
        "primary_subject": 10.0 if has_root else 0.0,
        "name_and_version": round(15.0 * comp_ratio(with_name_version), 1),
        "unique_identifiers": round(15.0 * comp_ratio(with_unique_id), 1),
        "supplier_metadata": round(10.0 * comp_ratio(with_supplier), 1),
        "dependency_graph": round(
            (7.5 if has_dep_graph else 0.0) + (7.5 * comp_ratio(connected_components) if has_dep_graph else 0.0),
            1,
        ),
        "hashes_and_licenses": round(
            5.0 * comp_ratio(with_strong_hash) + 5.0 * comp_ratio(with_license), 1
        ),
    }
    total = round(min(100.0, sum(breakdown.values())), 1)
    return total, breakdown


def validate_cyclonedx(data: dict[str, Any], file_path: str) -> FileReport:
    findings: list[Finding] = []
    spec_version = str(data.get("specVersion", "")).strip()
    format_valid = spec_version in SUPPORTED_CDX_VERSIONS
    if not format_valid:
        findings.append(
            Finding(
                rule_id="SBOM001",
                file=file_path,
                component="<document>",
                message=f"Unsupported or missing CycloneDX specVersion '{spec_version}' (supported: 1.4, 1.5, 1.6).",
            )
        )

    serial = str(data.get("serialNumber", "")).strip()
    has_doc_id = bool(serial and UUID_URN_RE.match(serial))
    if not serial:
        findings.append(
            Finding(
                rule_id="SBOM002",
                file=file_path,
                component="<document>",
                message="CycloneDX SBOM is missing 'serialNumber' (urn:uuid:...).",
            )
        )
    elif not has_doc_id:
        findings.append(
            Finding(
                rule_id="SBOM002",
                file=file_path,
                component="<document>",
                message=f"CycloneDX serialNumber '{serial}' is not a valid urn:uuid identifier.",
            )
        )

    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    ts = str(meta.get("timestamp", "")).strip()
    has_ts_valid = False
    if not ts:
        findings.append(
            Finding(
                rule_id="SBOM003",
                file=file_path,
                component="<metadata>",
                message="CycloneDX metadata.timestamp is missing.",
            )
        )
    elif not _is_valid_iso8601(ts):
        findings.append(
            Finding(
                rule_id="SBOM004",
                file=file_path,
                component="<metadata>",
                message=f"CycloneDX metadata.timestamp '{ts}' is not a valid RFC 3339 / ISO-8601 timestamp.",
            )
        )
    else:
        has_ts_valid = True

    tools = meta.get("tools")
    authors = meta.get("authors")
    has_tools = False
    if isinstance(tools, list) and len(tools) > 0:
        has_tools = True
    elif isinstance(tools, dict) and (
        (isinstance(tools.get("components"), list) and len(tools["components"]) > 0)
        or (isinstance(tools.get("services"), list) and len(tools["services"]) > 0)
    ):
        has_tools = True
    has_authors = isinstance(authors, list) and len(authors) > 0
    has_author_or_tool = has_tools or has_authors
    if not has_author_or_tool:
        findings.append(
            Finding(
                rule_id="SBOM005",
                file=file_path,
                component="<metadata>",
                message="CycloneDX metadata omits both 'tools' and 'authors'.",
            )
        )

    root_comp = meta.get("component")
    has_root = isinstance(root_comp, dict) and bool(str(root_comp.get("name", "")).strip())
    root_ref = str(root_comp.get("bom-ref", "")).strip() if isinstance(root_comp, dict) else ""
    if not has_root:
        findings.append(
            Finding(
                rule_id="SBOM006",
                file=file_path,
                component="<metadata>",
                message="CycloneDX metadata.component (primary subject) is missing.",
            )
        )

    components = data.get("components")
    if not isinstance(components, list) or len(components) == 0:
        findings.append(
            Finding(
                rule_id="SBOM007",
                file=file_path,
                component="<document>",
                message="CycloneDX SBOM has an empty or missing 'components' list.",
            )
        )
        components = []

    seen_refs: set[str] = set()
    all_valid_refs: set[str] = set()
    if root_ref:
        all_valid_refs.add(root_ref)

    with_name_version = 0
    with_unique_id = 0
    with_supplier = 0
    with_strong_hash = 0
    with_license = 0
    comp_refs: list[tuple[str, str]] = []

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name", "")).strip()
        version = str(comp.get("version", "")).strip()
        bom_ref = str(comp.get("bom-ref", "")).strip()
        label = name or bom_ref or f"components[{idx}]"

        if bom_ref:
            if bom_ref in seen_refs:
                findings.append(
                    Finding(
                        rule_id="SBOM023",
                        file=file_path,
                        component=label,
                        message=f"Duplicate CycloneDX bom-ref '{bom_ref}'.",
                    )
                )
            seen_refs.add(bom_ref)
            all_valid_refs.add(bom_ref)
            comp_refs.append((bom_ref, label))

        has_name = bool(name)
        if not has_name:
            findings.append(
                Finding(
                    rule_id="SBOM008",
                    file=file_path,
                    component=label,
                    message=f"Component at index {idx} is missing a 'name'.",
                )
            )

        has_version = _is_nonempty(version)
        if not has_version:
            findings.append(
                Finding(
                    rule_id="SBOM009",
                    file=file_path,
                    component=label,
                    message=f"Component '{label}' is missing a concrete 'version'.",
                )
            )
        elif FLOATING_VERSION_RE.match(version):
            findings.append(
                Finding(
                    rule_id="SBOM010",
                    file=file_path,
                    component=label,
                    message=f"Component '{label}' uses unpinned/floating version '{version}'.",
                )
            )

        if has_name and has_version:
            with_name_version += 1

        purl = str(comp.get("purl", "")).strip()
        cpe = str(comp.get("cpe", "")).strip()
        if not purl and not cpe:
            findings.append(
                Finding(
                    rule_id="SBOM011",
                    file=file_path,
                    component=label,
                    message=f"Component '{label}' is missing both 'purl' and 'cpe' unique identifiers.",
                )
            )
        else:
            valid_id = False
            if purl:
                if not PURL_RE.match(purl):
                    findings.append(
                        Finding(
                            rule_id="SBOM012",
                            file=file_path,
                            component=label,
                            message=f"Component '{label}' has malformed purl '{purl}'.",
                        )
                    )
                else:
                    valid_id = True
            if cpe:
                if not CPE23_RE.match(cpe):
                    findings.append(
                        Finding(
                            rule_id="SBOM013",
                            file=file_path,
                            component=label,
                            message=f"Component '{label}' has malformed CPE 2.3 '{cpe}'.",
                        )
                    )
                else:
                    valid_id = True
            if valid_id:
                with_unique_id += 1

        raw_hashes = comp.get("hashes")
        hash_pairs: list[tuple[str, str]] = []
        if isinstance(raw_hashes, list):
            for h in raw_hashes:
                if isinstance(h, dict) and h.get("alg") and h.get("content") is not None:
                    hash_pairs.append((str(h["alg"]), str(h["content"])))
        if _validate_hashes(hash_pairs, file_path, label, findings):
            with_strong_hash += 1

        supplier = comp.get("supplier")
        sup_name = supplier.get("name") if isinstance(supplier, dict) else supplier
        has_sup = _is_nonempty(sup_name) or _is_nonempty(comp.get("publisher")) or _is_nonempty(comp.get("author"))
        if not has_sup:
            findings.append(
                Finding(
                    rule_id="SBOM017",
                    file=file_path,
                    component=label,
                    message=f"Component '{label}' is missing supplier/publisher/author metadata.",
                )
            )
        else:
            with_supplier += 1

        licenses = comp.get("licenses")
        if not isinstance(licenses, list) or len(licenses) == 0:
            findings.append(
                Finding(
                    rule_id="SBOM021",
                    file=file_path,
                    component=label,
                    message=f"Component '{label}' has no license information.",
                )
            )
        else:
            concrete_lic = False
            saw_noassertion = False
            for lic in licenses:
                if not isinstance(lic, dict):
                    continue
                expr = str(lic.get("expression", "")).strip()
                lic_obj = lic.get("license") if isinstance(lic.get("license"), dict) else {}
                lid = str(lic_obj.get("id", "")).strip()
                lname = str(lic_obj.get("name", "")).strip()
                chosen = expr or lid or lname
                if chosen.upper() in ("NOASSERTION", "NONE"):
                    saw_noassertion = True
                elif chosen:
                    concrete_lic = True
            if concrete_lic:
                with_license += 1
            elif saw_noassertion:
                findings.append(
                    Finding(
                        rule_id="SBOM022",
                        file=file_path,
                        component=label,
                        message=f"Component '{label}' has incomplete license assertion (NOASSERTION/NONE).",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="SBOM021",
                        file=file_path,
                        component=label,
                        message=f"Component '{label}' has empty license entry.",
                    )
                )

    # Dependency graph (SBOM018, SBOM019, SBOM020)
    deps = data.get("dependencies")
    has_dep_graph = isinstance(deps, list) and len(deps) > 0
    connected_refs: set[str] = set()
    if not has_dep_graph:
        findings.append(
            Finding(
                rule_id="SBOM018",
                file=file_path,
                component="<dependencies>",
                message="CycloneDX SBOM is missing a 'dependencies' relationship graph.",
            )
        )
    else:
        for entry in deps:
            if not isinstance(entry, dict):
                continue
            ref = str(entry.get("ref", "")).strip()
            if ref:
                if all_valid_refs and ref not in all_valid_refs:
                    findings.append(
                        Finding(
                            rule_id="SBOM020",
                            file=file_path,
                            component=ref,
                            message=f"Dependency entry references unknown bom-ref '{ref}'.",
                        )
                    )
                else:
                    connected_refs.add(ref)
            depends_on = entry.get("dependsOn")
            if isinstance(depends_on, list):
                for target in depends_on:
                    t = str(target).strip()
                    if t:
                        if all_valid_refs and t not in all_valid_refs:
                            findings.append(
                                Finding(
                                    rule_id="SBOM020",
                                    file=file_path,
                                    component=ref or "<dependencies>",
                                    message=f"Dependency target '{t}' does not match any declared component bom-ref.",
                                )
                            )
                        else:
                            connected_refs.add(t)

        for ref, label in comp_refs:
            if ref not in connected_refs:
                findings.append(
                    Finding(
                        rule_id="SBOM019",
                        file=file_path,
                        component=label,
                        message=f"Component '{label}' (bom-ref '{ref}') is orphaned from the dependency graph.",
                    )
                )

    # Vulnerability / VEX check (SBOM024)
    vulns = data.get("vulnerabilities")
    if isinstance(vulns, list):
        for idx, v in enumerate(vulns):
            if not isinstance(v, dict):
                continue
            vid = str(v.get("id", "")).strip()
            affects = v.get("affects")
            ratings = v.get("ratings")
            analysis = v.get("analysis")
            has_affects = isinstance(affects, list) and len(affects) > 0
            has_context = (isinstance(ratings, list) and len(ratings) > 0) or (
                isinstance(analysis, dict) and bool(analysis.get("state"))
            )
            if not vid or not has_affects or not has_context:
                findings.append(
                    Finding(
                        rule_id="SBOM024",
                        file=file_path,
                        component=vid or f"vulnerabilities[{idx}]",
                        message="Vulnerability/VEX record is missing required id, affects, or ratings/analysis.state.",
                    )
                )

    connected_count = sum(1 for ref, _ in comp_refs if ref in connected_refs)
    score, breakdown = _compute_ntia_score(
        format_valid=format_valid,
        has_doc_id=has_doc_id,
        has_timestamp_valid=has_ts_valid,
        has_author_or_tool=has_author_or_tool,
        has_root=has_root,
        total_components=len(components),
        with_name_version=with_name_version,
        with_unique_id=with_unique_id,
        with_supplier=with_supplier,
        has_dep_graph=has_dep_graph,
        connected_components=connected_count,
        with_strong_hash=with_strong_hash,
        with_license=with_license,
    )

    return FileReport(
        file=file_path,
        sbom_format="CycloneDX",
        spec_version=spec_version or "unknown",
        component_count=len(components),
        ntia_score=score,
        ntia_breakdown=breakdown,
        findings=findings,
    )


def validate_spdx(data: dict[str, Any], file_path: str) -> FileReport:
    findings: list[Finding] = []
    spec_version = str(data.get("spdxVersion", "")).strip()
    format_valid = spec_version in SUPPORTED_SPDX_VERSIONS
    if not format_valid:
        findings.append(
            Finding(
                rule_id="SBOM001",
                file=file_path,
                component="<document>",
                message=f"Unsupported or missing SPDX spdxVersion '{spec_version}' (supported: SPDX-2.2, SPDX-2.3).",
            )
        )

    doc_ns = str(data.get("documentNamespace", "")).strip()
    doc_spdxid = str(data.get("SPDXID", "")).strip()
    has_doc_id = bool(doc_ns and doc_spdxid)
    if not has_doc_id:
        findings.append(
            Finding(
                rule_id="SBOM002",
                file=file_path,
                component="<document>",
                message="SPDX document is missing 'documentNamespace' and/or 'SPDXID'.",
            )
        )

    creation = data.get("creationInfo") if isinstance(data.get("creationInfo"), dict) else {}
    ts = str(creation.get("created", "")).strip()
    has_ts_valid = False
    if not ts:
        findings.append(
            Finding(
                rule_id="SBOM003",
                file=file_path,
                component="<creationInfo>",
                message="SPDX creationInfo.created timestamp is missing.",
            )
        )
    elif not _is_valid_iso8601(ts):
        findings.append(
            Finding(
                rule_id="SBOM004",
                file=file_path,
                component="<creationInfo>",
                message=f"SPDX creationInfo.created '{ts}' is not a valid RFC 3339 / ISO-8601 timestamp.",
            )
        )
    else:
        has_ts_valid = True

    creators = creation.get("creators")
    has_author_or_tool = isinstance(creators, list) and len(creators) > 0
    if not has_author_or_tool:
        findings.append(
            Finding(
                rule_id="SBOM005",
                file=file_path,
                component="<creationInfo>",
                message="SPDX creationInfo.creators is missing or empty.",
            )
        )

    rels = data.get("relationships") if isinstance(data.get("relationships"), list) else []
    describes = data.get("documentDescribes")
    has_root = (isinstance(describes, list) and len(describes) > 0) or any(
        isinstance(r, dict) and str(r.get("relationshipType", "")).upper() == "DESCRIBES"
        for r in rels
    )
    if not has_root:
        findings.append(
            Finding(
                rule_id="SBOM006",
                file=file_path,
                component="<document>",
                message="SPDX SBOM does not identify a primary subject via documentDescribes or DESCRIBES relationship.",
            )
        )

    packages = data.get("packages")
    if not isinstance(packages, list) or len(packages) == 0:
        findings.append(
            Finding(
                rule_id="SBOM007",
                file=file_path,
                component="<document>",
                message="SPDX SBOM has an empty or missing 'packages' list.",
            )
        )
        packages = []

    seen_ids: set[str] = set()
    all_valid_ids: set[str] = {doc_spdxid} if doc_spdxid else {"SPDXRef-DOCUMENT"}
    pkg_ids: list[tuple[str, str]] = []

    with_name_version = 0
    with_unique_id = 0
    with_supplier = 0
    with_strong_hash = 0
    with_license = 0

    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("versionInfo", "")).strip()
        spdx_id = str(pkg.get("SPDXID", "")).strip()
        label = name or spdx_id or f"packages[{idx}]"

        if spdx_id:
            if spdx_id in seen_ids:
                findings.append(
                    Finding(
                        rule_id="SBOM023",
                        file=file_path,
                        component=label,
                        message=f"Duplicate SPDX package identifier '{spdx_id}'.",
                    )
                )
            seen_ids.add(spdx_id)
            all_valid_ids.add(spdx_id)
            pkg_ids.append((spdx_id, label))

        has_name = bool(name)
        if not has_name:
            findings.append(
                Finding(
                    rule_id="SBOM008",
                    file=file_path,
                    component=label,
                    message=f"SPDX package at index {idx} is missing 'name'.",
                )
            )

        has_version = _is_nonempty(version)
        if not has_version:
            findings.append(
                Finding(
                    rule_id="SBOM009",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' is missing 'versionInfo'.",
                )
            )
        elif FLOATING_VERSION_RE.match(version):
            findings.append(
                Finding(
                    rule_id="SBOM010",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' uses unpinned/floating version '{version}'.",
                )
            )

        if has_name and has_version:
            with_name_version += 1

        ext_refs = pkg.get("externalRefs") if isinstance(pkg.get("externalRefs"), list) else []
        purls = [
            str(r.get("referenceLocator", "")).strip()
            for r in ext_refs
            if isinstance(r, dict) and str(r.get("referenceType", "")).lower() == "purl"
        ]
        cpes = [
            str(r.get("referenceLocator", "")).strip()
            for r in ext_refs
            if isinstance(r, dict) and str(r.get("referenceType", "")).lower().startswith("cpe23")
        ]
        if not purls and not cpes:
            findings.append(
                Finding(
                    rule_id="SBOM011",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' is missing externalRefs purl and cpe23Type.",
                )
            )
        else:
            valid_id = False
            for p in purls:
                if not PURL_RE.match(p):
                    findings.append(
                        Finding(
                            rule_id="SBOM012",
                            file=file_path,
                            component=label,
                            message=f"SPDX package '{label}' has malformed purl '{p}'.",
                        )
                    )
                else:
                    valid_id = True
            for c in cpes:
                if not CPE23_RE.match(c):
                    findings.append(
                        Finding(
                            rule_id="SBOM013",
                            file=file_path,
                            component=label,
                            message=f"SPDX package '{label}' has malformed CPE 2.3 '{c}'.",
                        )
                    )
                else:
                    valid_id = True
            if valid_id:
                with_unique_id += 1

        checksums = pkg.get("checksums") if isinstance(pkg.get("checksums"), list) else []
        hash_pairs = [
            (str(c.get("algorithm", "")), str(c.get("checksumValue", "")))
            for c in checksums
            if isinstance(c, dict) and c.get("algorithm") and c.get("checksumValue") is not None
        ]
        if _validate_hashes(hash_pairs, file_path, label, findings):
            with_strong_hash += 1

        has_sup = _is_nonempty(pkg.get("supplier")) or _is_nonempty(pkg.get("originator"))
        if not has_sup:
            findings.append(
                Finding(
                    rule_id="SBOM017",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' is missing supplier/originator metadata.",
                )
            )
        else:
            with_supplier += 1

        lic_conc = str(pkg.get("licenseConcluded", "")).strip()
        lic_decl = str(pkg.get("licenseDeclared", "")).strip()
        if not lic_conc and not lic_decl:
            findings.append(
                Finding(
                    rule_id="SBOM021",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' is missing licenseConcluded and licenseDeclared.",
                )
            )
        elif _is_nonempty(lic_conc) or _is_nonempty(lic_decl):
            with_license += 1
        else:
            findings.append(
                Finding(
                    rule_id="SBOM022",
                    file=file_path,
                    component=label,
                    message=f"SPDX package '{label}' has NOASSERTION/NONE license.",
                )
            )

    has_dep_graph = len(rels) > 0
    connected_ids: set[str] = set()
    if not has_dep_graph:
        findings.append(
            Finding(
                rule_id="SBOM018",
                file=file_path,
                component="<relationships>",
                message="SPDX SBOM is missing a 'relationships' dependency graph.",
            )
        )
    else:
        for rel in rels:
            if not isinstance(rel, dict):
                continue
            src = str(rel.get("spdxElementId", "")).strip()
            dst = str(rel.get("relatedSpdxElement", "")).strip()
            for elem in (src, dst):
                if not elem or elem.upper() in ("NONE", "NOASSERTION"):
                    continue
                if elem not in all_valid_ids:
                    findings.append(
                        Finding(
                            rule_id="SBOM020",
                            file=file_path,
                            component=elem,
                            message=f"SPDX relationship references unknown SPDXID '{elem}'.",
                        )
                    )
                else:
                    connected_ids.add(elem)
        for pid, label in pkg_ids:
            if pid not in connected_ids:
                findings.append(
                    Finding(
                        rule_id="SBOM019",
                        file=file_path,
                        component=label,
                        message=f"SPDX package '{label}' ({pid}) is orphaned from the relationships graph.",
                    )
                )

    connected_count = sum(1 for pid, _ in pkg_ids if pid in connected_ids)
    score, breakdown = _compute_ntia_score(
        format_valid=format_valid,
        has_doc_id=has_doc_id,
        has_timestamp_valid=has_ts_valid,
        has_author_or_tool=has_author_or_tool,
        has_root=has_root,
        total_components=len(packages),
        with_name_version=with_name_version,
        with_unique_id=with_unique_id,
        with_supplier=with_supplier,
        has_dep_graph=has_dep_graph,
        connected_components=connected_count,
        with_strong_hash=with_strong_hash,
        with_license=with_license,
    )

    return FileReport(
        file=file_path,
        sbom_format="SPDX",
        spec_version=spec_version or "unknown",
        component_count=len(packages),
        ntia_score=score,
        ntia_breakdown=breakdown,
        findings=findings,
    )


def validate_sbom_text(text: str, file_path: str) -> FileReport:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return FileReport(
            file=file_path,
            sbom_format="unknown",
            spec_version="unknown",
            component_count=0,
            ntia_score=0.0,
            findings=[
                Finding(
                    rule_id="SBOM001",
                    file=file_path,
                    component="<document>",
                    message=f"Invalid JSON document: {exc}",
                )
            ],
        )

    if not isinstance(data, dict):
        return FileReport(
            file=file_path,
            sbom_format="unknown",
            spec_version="unknown",
            component_count=0,
            ntia_score=0.0,
            findings=[
                Finding(
                    rule_id="SBOM001",
                    file=file_path,
                    component="<document>",
                    message="SBOM JSON root must be an object.",
                )
            ],
        )

    if data.get("bomFormat") == "CycloneDX" or "specVersion" in data:
        return validate_cyclonedx(data, file_path)
    if "spdxVersion" in data or "SPDXID" in data:
        return validate_spdx(data, file_path)

    return FileReport(
        file=file_path,
        sbom_format="unknown",
        spec_version="unknown",
        component_count=0,
        ntia_score=0.0,
        findings=[
            Finding(
                rule_id="SBOM001",
                file=file_path,
                component="<document>",
                message="Unrecognized SBOM JSON format (expected CycloneDX or SPDX).",
            )
        ],
    )


def collect_sbom_files(paths: list[str]) -> list[Path]:
    targets: list[Path] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
                for fname in sorted(files):
                    if fname.lower().endswith(".json"):
                        targets.append(Path(root) / fname)
    return targets


def validate_paths(paths: list[str], ignore_rules: set[str] | None = None) -> ValidationResult:
    ignore_set = {r.strip().upper() for r in (ignore_rules or set()) if r.strip()}
    result = ValidationResult()
    for fp in collect_sbom_files(paths):
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rep = validate_sbom_text(text, str(fp))
        rep.findings = [f for f in rep.findings if f.rule_id not in ignore_set]
        result.reports.append(rep)
        result.findings.extend(rep.findings)

    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.rule_id, f.component)
    )
    return result
