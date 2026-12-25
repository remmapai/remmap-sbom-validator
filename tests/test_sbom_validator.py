"""Unit tests for remmap-sbom-validator."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_sbom_validator.cli import main
from remmap_sbom_validator.engine import validate_paths, validate_sbom_text
from remmap_sbom_validator.report import format_json, format_sarif
from remmap_sbom_validator.rules import RULES


class TestSbomValidator(unittest.TestCase):
    def test_rule_catalog_has_24_rules(self) -> None:
        self.assertEqual(len(RULES), 24)
        self.assertEqual([r.id for r in RULES], [f"SBOM{i:03d}" for i in range(1, 25)])

    def test_compliant_cyclonedx_scores_100_and_zero_findings(self) -> None:
        fp = Path(__file__).resolve().parent.parent / "examples" / "compliant" / "cyclonedx-1.6.json"
        rep = validate_sbom_text(fp.read_text(encoding="utf-8"), str(fp))
        self.assertEqual(rep.sbom_format, "CycloneDX")
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.ntia_score, 100.0)

    def test_compliant_spdx_scores_100_and_zero_findings(self) -> None:
        fp = Path(__file__).resolve().parent.parent / "examples" / "compliant" / "spdx-2.3.json"
        rep = validate_sbom_text(fp.read_text(encoding="utf-8"), str(fp))
        self.assertEqual(rep.sbom_format, "SPDX")
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.ntia_score, 100.0)

    def test_incomplete_cyclonedx_detects_all_gaps(self) -> None:
        fp = Path(__file__).resolve().parent.parent / "examples" / "incomplete" / "cyclonedx-gaps.json"
        rep = validate_sbom_text(fp.read_text(encoding="utf-8"), str(fp))
        ids = {f.rule_id for f in rep.findings}
        for expected in (
            "SBOM002", "SBOM004", "SBOM005", "SBOM006", "SBOM008",
            "SBOM009", "SBOM010", "SBOM011", "SBOM012", "SBOM014",
            "SBOM015", "SBOM017", "SBOM020", "SBOM021", "SBOM022",
            "SBOM023", "SBOM024",
        ):
            self.assertIn(expected, ids, f"Missing expected rule {expected}")
        self.assertLess(rep.ntia_score, 50.0)

    def test_invalid_json_and_unrecognized_format(self) -> None:
        rep_bad = validate_sbom_text("{not valid json", "bad.json")
        self.assertEqual([f.rule_id for f in rep_bad.findings], ["SBOM001"])
        rep_unk = validate_sbom_text(json.dumps({"hello": "world"}), "unknown.json")
        self.assertEqual([f.rule_id for f in rep_unk.findings], ["SBOM001"])

    def test_unsupported_spec_version(self) -> None:
        doc = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.2", "components": []})
        rep = validate_sbom_text(doc, "old.cdx.json")
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("SBOM001", ids)
        self.assertIn("SBOM007", ids)

    def test_spdx_missing_fields_and_orphan_package(self) -> None:
        doc = json.dumps({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": "https://example.org/ns",
            "creationInfo": {"created": "2026-12-25T12:00:00Z", "creators": ["Tool: test-1.0"]},
            "documentDescribes": ["SPDXRef-PkgA"],
            "packages": [
                {
                    "name": "pkg-a",
                    "SPDXID": "SPDXRef-PkgA",
                    "versionInfo": "1.0.0",
                    "supplier": "Organization: Example",
                    "licenseConcluded": "MIT",
                    "checksums": [{"algorithm": "SHA256", "checksumValue": "bad-hex"}],
                    "externalRefs": [
                        {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:bad"}
                    ],
                },
                {
                    "name": "orphan-pkg",
                    "SPDXID": "SPDXRef-Orphan",
                    "versionInfo": "^2.0.0",
                    "licenseConcluded": "NOASSERTION",
                },
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-PkgA"}
            ],
        })
        rep = validate_sbom_text(doc, "spdx.json")
        ids = {f.rule_id for f in rep.findings}
        for expected in ("SBOM010", "SBOM013", "SBOM016", "SBOM019", "SBOM022"):
            self.assertIn(expected, ids, f"Missing expected rule {expected}")

    def test_missing_dependency_graph_spdx_and_cdx(self) -> None:
        spdx = json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentNamespace": "https://x", "packages": []})
        self.assertIn("SBOM018", {f.rule_id for f in validate_sbom_text(spdx, "a.json").findings})
        cdx = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
        self.assertIn("SBOM018", {f.rule_id for f in validate_sbom_text(cdx, "b.json").findings})

    def test_sarif_210_output_valid(self) -> None:
        inc = Path(__file__).resolve().parent.parent / "examples" / "incomplete"
        res = validate_paths([str(inc)])
        sarif = json.loads(format_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "remmap-sbom-validator")
        self.assertEqual(len(driver["rules"]), 24)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 15)

    def test_json_output_and_ignore_rules(self) -> None:
        inc = Path(__file__).resolve().parent.parent / "examples" / "incomplete"
        res = validate_paths([str(inc)], ignore_rules={"SBOM002", "SBOM022"})
        ids = {f.rule_id for f in res.findings}
        self.assertNotIn("SBOM002", ids)
        self.assertNotIn("SBOM022", ids)
        parsed = json.loads(format_json(res))
        self.assertEqual(parsed["tool"], "remmap-sbom-validator")
        self.assertEqual(parsed["summary"]["files_validated"], 1)

    def test_ntia_min_score_threshold_exit_code(self) -> None:
        comp = str(Path(__file__).resolve().parent.parent / "examples" / "compliant")
        inc = str(Path(__file__).resolve().parent.parent / "examples" / "incomplete")

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main([comp, "--ntia-min-score", "100", "--fail-on", "info"]), 0)

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main([inc, "--ntia-min-score", "80", "--fail-on", "none"]), 1)

    def test_cli_rules_and_sarif_file_output(self) -> None:
        inc = str(Path(__file__).resolve().parent.parent / "examples" / "incomplete")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--rules"]), 0)
        self.assertIn("SBOM001", buf.getvalue())
        self.assertIn("SBOM024", buf.getvalue())

        with tempfile.TemporaryDirectory() as td:
            out_sarif = Path(td) / "report.sarif"
            rc = main([inc, "--format", "sarif", "--fail-on", "none", "--output", str(out_sarif)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
