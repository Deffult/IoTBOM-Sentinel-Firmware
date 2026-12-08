import datetime, io, json, os, shutil, sys, tempfile, unittest, contextlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import iotbom_sentinel as S  # noqa: E402

AS_OF = datetime.date(2026, 12, 1)
SHA = "0123456789abcdef" * 4  # valid, non-placeholder SHA-256 shape


def cdx(components, **extra):
    d = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:test", "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "t"}]},
         "components": components}
    d.update(extra)
    return d


def good(name="demo", **kw):
    c = {"name": name, "version": "1.0.0", "purl": f"pkg:generic/{name}@1.0.0", "supplier": {"name": "S"}, "licenses": [{"license": {"id": "MIT"}}],
         "hashes": [{"alg": "SHA-256", "content": SHA}], "bom-ref": name}
    c.update(kw)
    return c


def ids(doc, **kw):
    kw.setdefault("as_of", AS_OF)
    return [f["rule_id"] for f in S.scan_document(doc, **kw)]


class DocumentRules(unittest.TestCase):
    def test_good_component_is_clean(self):
        self.assertEqual([], ids(cdx([good()])))

    def test_missing_metadata(self):
        r = ids({"bomFormat": "CycloneDX", "components": [{"name": "x"}]})
        for rule in ("BOM-002", "BOM-003", "BOM-007", "BOM-011", "COMP-002", "COMP-004", "COMP-005", "COMP-006", "COMP-013"):
            self.assertIn(rule, r)

    def test_format_marker(self):
        self.assertIn("BOM-001", ids({"components": [good()]}))

    def test_empty_and_malformed(self):
        self.assertIn("BOM-005", ids(cdx([])))
        self.assertIn("BOM-006", ids(cdx(["oops"])))

    def test_dependencies_malformed(self):
        self.assertIn("BOM-008", ids(cdx([good()], dependencies="x")))
        self.assertIn("BOM-008", ids(cdx([good()], dependencies=["x"])))

    def test_dangling_and_duplicate_refs(self):
        self.assertIn("BOM-009", ids(cdx([good()], dependencies=[{"ref": "demo", "dependsOn": ["missing"]}])))
        self.assertIn("BOM-010", ids(cdx([good("a", **{"bom-ref": "same"}), good("b", **{"bom-ref": "same"})])))

    def test_orphan_component(self):
        d = cdx([good("a"), good("b"), good("c")], dependencies=[{"ref": "a", "dependsOn": ["b"]}])
        self.assertIn("BOM-012", ids(d))
        self.assertNotIn("BOM-012", ids(cdx([good("a"), good("b")], dependencies=[{"ref": "a", "dependsOn": ["b"]}])))

    def test_nested_components_are_scanned(self):
        inner = {"name": "inner", "version": "latest"}
        self.assertIn("COMP-002", ids(cdx([good(components=[inner])])))

    def test_spdx(self):
        d = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "creationInfo": {"created": "x", "creators": ["Tool: t"]},
             "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1", "licenseConcluded": "MIT", "supplier": "Organization: S",
                           "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/a@1"}],
                           "checksums": [{"algorithm": "SHA256", "checksumValue": SHA}]}],
             "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-a", "relationshipType": "DESCRIBES"}]}
        self.assertEqual([], ids(d))  # regression: v0.4.0 wrongly flagged SPDX checksums as incomplete
        d["relationships"].append({"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-missing", "relationshipType": "DEPENDS_ON"})
        self.assertIn("BOM-009", ids(d))
        self.assertIn("BOM-004", ids({"spdxVersion": "SPDX-2.3", "packages": []}))


class ComponentRules(unittest.TestCase):
    def test_versions(self):
        for v in ("", "latest", "^1.2", "~1.0", ">=1.0", "*", "main", "1.x", "1.0-SNAPSHOT", "unknown"):
            self.assertIn("COMP-002", ids(cdx([good(version=v)])), v)
        for v in ("1.0.0", "2024.11", "v3.1", "1.0.0-rc1", "1.0.0+build5"):
            self.assertNotIn("COMP-002", ids(cdx([good(version=v)])), v)

    def test_duplicates(self):
        self.assertIn("COMP-003", ids(cdx([good("lib", **{"bom-ref": "a"}), good("lib", **{"bom-ref": "b", "purl": "pkg:generic/other@1"})])))
        self.assertIn("COMP-008", ids(cdx([good("a"), good("b", purl="pkg:generic/a@1.0.0")])))

    def test_purl(self):
        self.assertIn("COMP-007", ids(cdx([good(purl="not-a-purl")])))
        self.assertNotIn("COMP-007", ids(cdx([good(purl="pkg:npm/%40scope/name@1.0.0?arch=x86#sub")])))

    def test_license_variants(self):
        self.assertIn("COMP-005", ids(cdx([good(licenses=[])])))
        # regression: v0.4.0 never flagged a NOASSERTION license id inside CycloneDX license objects
        self.assertIn("COMP-005", ids(cdx([good(licenses=[{"license": {"id": "NOASSERTION"}}])])))
        self.assertIn("COMP-009", ids(cdx([good(licenses=[{"license": {"name": "Vendor EULA"}}])])))
        self.assertIn("COMP-009", ids(cdx([good(licenses=[{"license": {"id": "LicenseRef-custom"}}])])))
        self.assertNotIn("COMP-009", ids(cdx([good(licenses=[{"expression": "MIT OR Apache-2.0"}])])))

    def test_checksums(self):
        self.assertIn("COMP-011", ids(cdx([good(hashes=[{"alg": "SHA-256", "content": "1234"}])])))
        self.assertIn("COMP-010", ids(cdx([good(hashes=[{"alg": "SHA-256"}])])))
        self.assertIn("COMP-010", ids(cdx([good(hashes=["x"])])))
        self.assertIn("COMP-012", ids(cdx([good(hashes=[{"alg": "MD5", "content": "a1" * 16}])])))
        self.assertIn("COMP-013", ids(cdx([good(hashes=[])])))
        self.assertIn("COMP-014", ids(cdx([good(hashes=[{"alg": "SHA-256", "content": "a" * 64}])])))
        self.assertNotIn("COMP-011", ids(cdx([good(hashes=[{"alg": "SHA3-256", "content": SHA}])])))

    def test_keyword_heuristics(self):
        r = ids(cdx([good("mbedtls-md5")]))
        self.assertIn("CRYPTO-001", r)
        self.assertIn("CRYPTO-002", r)


class Cbom(unittest.TestCase):
    def asset(self, kind, **props):
        return {"type": "cryptographic-asset", "bom-ref": "x", "name": props.pop("name", "asset"), "cryptoProperties": dict(assetType=kind, **props)}

    def test_assets_do_not_need_package_metadata(self):
        self.assertEqual([], ids(cdx([self.asset("algorithm", name="AES-256-GCM", algorithmProperties={"primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 1})])))

    def test_weak_algorithms(self):
        for name, ps in (("MD5", ""), ("SHA-1", ""), ("3DES", ""), ("RC4", ""), ("RSA", "1024")):
            r = ids(cdx([self.asset("algorithm", name=name, algorithmProperties={"primitive": "x", "classicalSecurityLevel": 1, "parameterSetIdentifier": ps})]))
            self.assertIn("CBOM-002", r, name)
        self.assertNotIn("CBOM-002", ids(cdx([self.asset("algorithm", name="RSA", algorithmProperties={"primitive": "x", "classicalSecurityLevel": 1, "parameterSetIdentifier": "3072"})])))

    def test_quantum_note_and_incomplete(self):
        r = ids(cdx([self.asset("algorithm", name="ECDSA-P256", algorithmProperties={"primitive": "signature"})]))
        self.assertIn("CBOM-003", r)
        self.assertIn("CBOM-004", r)
        pq = self.asset("algorithm", name="ML-KEM-768", algorithmProperties={"primitive": "kem", "classicalSecurityLevel": 192, "nistQuantumSecurityLevel": 3})
        self.assertNotIn("CBOM-003", ids(cdx([pq])))

    def test_protocol_and_certificate(self):
        self.assertIn("CBOM-006", ids(cdx([self.asset("protocol", protocolProperties={"type": "tls", "version": "1.0"})])))
        self.assertNotIn("CBOM-006", ids(cdx([self.asset("protocol", protocolProperties={"type": "tls", "version": "1.3"})])))
        cert = self.asset("certificate", certificateProperties={"notValidAfter": "2025-01-01T00:00:00Z"})
        self.assertIn("CBOM-005", ids(cdx([cert])))
        earlier = [f["rule_id"] for f in S.scan_document(cdx([cert]), as_of=datetime.date(2024, 6, 1))]
        self.assertNotIn("CBOM-005", earlier)
        self.assertIn("CBOM-001", ids(cdx([self.asset("certificate", certificateProperties={"notValidAfter": "garbage"})])))
        self.assertIn("BOM-009", ids(cdx([self.asset("certificate", certificateProperties={"signatureAlgorithmRef": "nope"})])))

    def test_missing_asset_type(self):
        self.assertIn("CBOM-001", ids(cdx([{"type": "cryptographic-asset", "name": "x"}])))


class AiBom(unittest.TestCase):
    def test_model_rules(self):
        m = good("m", type="machine-learning-model", hashes=[])
        r = ids(cdx([m]))
        self.assertIn("AI-001", r)
        self.assertIn("AI-002", r)
        m2 = good("m", type="machine-learning-model", modelCard={"considerations": {}})
        self.assertIn("AI-003", ids(cdx([m2])))
        ok = good("m", type="machine-learning-model", modelCard={"modelParameters": {"datasets": [{"ref": "d"}]}, "considerations": {"useCases": ["u"]}})
        self.assertEqual([], [i for i in ids(cdx([ok])) if i.startswith("AI-")])

    def test_dataset_provenance(self):
        d = good("d", type="data", licenses=[])
        self.assertIn("AI-004", ids(cdx([d])))
        self.assertNotIn("AI-004", ids(cdx([good("d", type="data")])))


class Vex(unittest.TestCase):
    def test_vex(self):
        d = cdx([good()], vulnerabilities=[{"id": "V", "affects": [{"ref": "ghost"}], "analysis": {"state": "not_affected"}}])
        r = ids(d)
        self.assertIn("VEX-001", r)
        self.assertIn("VEX-002", r)
        ok = cdx([good()], vulnerabilities=[{"id": "V", "affects": [{"ref": "demo"}], "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}])
        self.assertEqual([], ids(ok))


class Advisories(unittest.TestCase):
    def test_version_compare(self):
        self.assertEqual(-1, S.compare_versions("1.2.9", "1.10.0"))
        self.assertEqual(0, S.compare_versions("v1.0", "1.0.0"))
        self.assertEqual(-1, S.compare_versions("1.0.0-rc1", "1.0.0"))
        self.assertIsNone(S.compare_versions("abc", "1.0"))

    def test_ranges(self):
        self.assertTrue(S.version_in_range("1.5.0", ">=1.0,<2.0"))
        self.assertFalse(S.version_in_range("2.0.0", ">=1.0,<2.0"))
        self.assertIsNone(S.version_in_range("1.0", "~~1"))

    def test_matching(self):
        d = cdx([good("demo")])
        exact = {"advisories": [{"id": "T-1", "purl": "pkg:generic/demo@1.0.0", "version": "1.0.0"}]}
        rng = {"advisories": [{"id": "T-2", "purl": "pkg:generic/demo", "affected": "<1.0.1"}]}
        miss = {"advisories": [{"id": "T-3", "purl": "pkg:generic/demo", "affected": ">=2.0"}, {"id": "T-4", "name": "demo", "version": "9.9"}]}
        self.assertIn("VULN-001", ids(d, advisories=exact))
        self.assertIn("VULN-001", ids(d, advisories=rng))
        self.assertNotIn("VULN-001", ids(d, advisories=miss))


class Verification(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.art = self.tmp / "art"
        shutil.copytree(ROOT / "fixtures/artifacts", self.art)
        self.doc = json.loads((ROOT / "fixtures/sample-clean-cyclonedx.json").read_text())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_verify(self):
        extras = {}
        found = S.scan_document(self.doc, verify_index=S.ArtifactIndex(self.art), as_of=AS_OF, extras=extras)
        return [f["rule_id"] for f in found], extras["verification"]

    def test_untouched_artifacts_verify(self):
        r, v = self.run_verify()
        self.assertEqual([], r)
        self.assertEqual((4, 0, 0, 0), (v["verified"], v["mismatched"], v["missing"], v["undeclared"]))

    def test_tamper_missing_undeclared(self):
        p = self.art / "lib/libsensor.so"
        b = bytearray(p.read_bytes()); b[3] ^= 1; p.write_bytes(bytes(b))
        (self.art / "firmware/app.bin").unlink()
        (self.art / "extra.bin").write_bytes(b"x")
        r, v = self.run_verify()
        self.assertEqual(["VER-001", "VER-002", "VER-003"], sorted(set(r)))
        self.assertEqual(1, v["undeclared"])

    def test_path_escape_is_rejected(self):
        self.doc["components"][0]["properties"][0]["value"] = "../../etc/passwd"
        r, _ = self.run_verify()
        self.assertIn("VER-005", r)

    def test_hash_lookup_without_path_hint(self):
        for c in self.doc["components"]:
            c["properties"] = []
        r, v = self.run_verify()
        self.assertEqual([], r)
        self.assertEqual(4, v["verified"])

    def test_symlinks_are_not_followed(self):
        try:
            os.symlink("/etc/hostname", self.art / "link")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        r, v = self.run_verify()
        self.assertEqual(4, v["files_in_directory"])


class Profiles(unittest.TestCase):
    def test_ntia_profile(self):
        d = {"bomFormat": "CycloneDX", "components": [{"name": "a", "version": "1"}, {"name": "b", "version": "1"}]}
        r = [f for f in S.scan_document(d, profile="ntia", as_of=AS_OF) if f["rule_id"] == "PROF-001"]
        elems = {f["evidence"] for f in r}
        self.assertTrue({"supplier", "unique identifier", "dependency relationship", "author of SBOM data", "timestamp"} <= elems)
        self.assertEqual([], [f for f in S.scan_document(cdx([good()], dependencies=[]), profile="ntia", as_of=AS_OF) if f["rule_id"] == "PROF-001"])

    def test_baseline(self):
        findings = S.scan_document(cdx([good(supplier=None)]), as_of=AS_OF)
        kept, n = S.apply_baseline(findings, {"suppress": [{"rule_id": "COMP-006", "component": "*"}]})
        self.assertEqual(1, n)
        self.assertNotIn("COMP-006", [f["rule_id"] for f in kept])


class Reports(unittest.TestCase):
    def test_sarif_structure(self):
        res = S.scan_file(ROOT / "fixtures/sample-risky-cyclonedx.json", as_of=AS_OF)
        sarif = S.sarif_report([res])
        run = sarif["runs"][0]
        self.assertEqual("2.1.0", sarif["version"])
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for r in run["results"]:
            self.assertIn(r["ruleId"], rule_ids)
            self.assertTrue(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(".json"))
            self.assertEqual(32, len(r["partialFingerprints"]["iotbomFinding/v1"]))
        fps = [r["partialFingerprints"]["iotbomFinding/v1"] for r in run["results"]]
        self.assertEqual(sorted(fps), sorted(S.sarif_report([res])["runs"][0]["results"][i]["partialFingerprints"]["iotbomFinding/v1"] for i in range(len(fps))))

    def test_catalog_is_consistent(self):
        for rid, (sev, cat, title) in S.RULES.items():
            self.assertIn(sev, S.SEVERITY)
            self.assertTrue(title and cat)
        self.assertEqual(len(S.RULES), len(S.list_rules_text().splitlines()))

    def test_every_rule_is_exercised(self):
        """Union of fixtures + the targeted docs below must trigger every catalog rule except INPUT-002."""
        seen = set()
        for fx in ("sample-risky-cyclonedx", "sample-cbom-aibom-cyclonedx", "sample-spdx", "sample-clean-cyclonedx"):
            seen |= {f["rule_id"] for f in S.scan_file(ROOT / f"fixtures/{fx}.json", profile="ntia", as_of=AS_OF)["findings"]}
        seen |= set(ids({"components": []}, profile="ntia"))
        seen |= set(ids({"spdxVersion": "SPDX-2.3", "packages": [], "relationships": 3}))
        seen |= set(ids(cdx(["x"])))
        seen |= set(ids(cdx([good(hashes=[{"alg": "SHA-256"}])])))
        seen |= set(ids(cdx([good()]), advisories={"advisories": [{"id": "a", "name": "demo", "version": "1.0.0"}]}))
        seen |= set(ids(cdx([{"name": "", "version": "1"}])))
        seen |= set(ids(cdx([good(hashes=[{"alg": "SHA-256", "content": "a" * 64}], licenses=[{"license": {"name": "EULA"}}])])))
        seen |= set(ids(cdx([{"type": "cryptographic-asset", "name": "ECDSA", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}}}])))
        seen |= set(ids(cdx([good(type="machine-learning-model", modelCard={"considerations": {}})])))
        seen |= {"INPUT-001"}
        missing = set(S.RULES) - seen - {"INPUT-002", "VER-001", "VER-002", "VER-003", "VER-005"}  # VER-* covered in Verification
        self.assertEqual(set(), missing)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = S.main(list(args))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        fx = str(ROOT / "fixtures")
        self.assertEqual(0, self.run_cli(f"{fx}/sample-clean-cyclonedx.json")[0])
        self.assertEqual(1, self.run_cli(f"{fx}/sample-risky-cyclonedx.json")[0])
        self.assertEqual(0, self.run_cli(f"{fx}/sample-risky-cyclonedx.json", "--fail-on", "none")[0])
        self.assertEqual(2, self.run_cli(str(ROOT / "nonexistent.json"))[0])
        self.assertEqual(2, self.run_cli(f"{fx}/sample-clean-cyclonedx.json", "--advisory-db", "/nonexistent")[0])
        self.assertEqual(2, self.run_cli(f"{fx}/sample-clean-cyclonedx.json", "--as-of", "yesterday")[0])
        self.assertEqual(2, self.run_cli(f"{fx}/sample-clean-cyclonedx.json", "--verify-dir", "/nonexistent")[0])

    def test_verify_cli_detects_tampering(self):
        fx = ROOT / "fixtures"
        self.assertEqual(0, self.run_cli(str(fx / "sample-clean-cyclonedx.json"), "--verify-dir", str(fx / "artifacts"))[0])
        code, out, _ = self.run_cli(str(fx / "sample-clean-cyclonedx.json"), "--verify-dir", str(fx / "artifacts-tampered"))
        self.assertEqual(1, code)
        self.assertIn("VER-001", out)

    def test_list_rules_and_multi_input(self):
        code, out, _ = self.run_cli("--list-rules")
        self.assertEqual(0, code)
        self.assertIn("VER-001", out)
        with tempfile.TemporaryDirectory() as t:
            for n in ("sample-clean-cyclonedx", "sample-risky-cyclonedx", "sample-spdx", "sample-cbom-aibom-cyclonedx"):
                shutil.copy(ROOT / f"fixtures/{n}.json", t)
            code, out, _ = self.run_cli(t, "--format", "json", "--fail-on", "none")
            self.assertEqual(0, code)
            self.assertEqual(4, len(json.loads(out)["results"]))
            # a directory containing a non-BOM JSON file reports an input error (exit 2)
            shutil.copy(ROOT / "fixtures/local-advisories.example.json", t)
            self.assertEqual(2, self.run_cli(t, "--fail-on", "none")[0])

    def test_json_output_file(self):
        with tempfile.TemporaryDirectory() as t:
            o = Path(t) / "r.json"
            self.run_cli(str(ROOT / "fixtures/sample-spdx.json"), "--format", "sarif", "--output", str(o), "--fail-on", "none")
            self.assertEqual("2.1.0", json.loads(o.read_text())["version"])


class Robustness(unittest.TestCase):
    def test_bad_inputs_become_findings(self):
        with tempfile.TemporaryDirectory() as t:
            for name, content in (("bad.json", "{bad"), ("list.json", "[1,2]"), ("nest.json", "[" * 5000 + "]" * 5000), ("empty.json", ""), ("unk.json", "{}")):
                p = Path(t) / name
                p.write_text(content)
                res = S.scan_file(p)
                self.assertEqual("INPUT-001", res["findings"][0]["rule_id"], name)
            p = Path(t) / "big.json"
            p.write_text('{"bomFormat":"CycloneDX"}')
            self.assertEqual("INPUT-001", S.scan_file(p, max_bytes=2)["findings"][0]["rule_id"])

    def test_utf8_bom_is_accepted(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "bom.json"
            p.write_bytes(b"\xef\xbb\xbf" + json.dumps(cdx([good()])).encode())
            self.assertEqual("cyclonedx", S.scan_file(p)["format"])

    def test_structural_fuzz_never_crashes(self):
        import random
        rng = random.Random(7)
        junk = [None, 1, 2.5, True, "s", [], {}, [None], {"a": 1}, ["x", 1], {"id": 5}]
        base = json.loads((ROOT / "fixtures/sample-cbom-aibom-cyclonedx.json").read_text())
        base2 = json.loads((ROOT / "fixtures/sample-clean-cyclonedx.json").read_text())
        spdx = json.loads((ROOT / "fixtures/sample-spdx.json").read_text())

        def paths(o, pre=()):
            yield pre
            if isinstance(o, dict):
                for k, v in o.items():
                    yield from paths(v, pre + (k,))
            elif isinstance(o, list):
                for i, v in enumerate(o):
                    yield from paths(v, pre + (i,))

        for seed_doc in (base, base2, spdx):
            allp = [p for p in paths(seed_doc) if p]
            for _ in range(400):
                d = json.loads(json.dumps(seed_doc))
                for _k in range(rng.randint(1, 3)):
                    p = rng.choice(allp)
                    try:
                        cur = d
                        for k in p[:-1]:
                            cur = cur[k]
                        if isinstance(cur, dict) == isinstance(p[-1], str):  # keep JSON-realizable (string keys only)
                            cur[p[-1]] = rng.choice(junk)
                    except (KeyError, IndexError, TypeError):
                        pass
                try:
                    found = S.scan_document(d, as_of=AS_OF, advisories={"advisories": [{"id": "x", "name": "demo", "affected": "<9"}]})
                except ValueError:
                    continue  # documented: structurally unusable top-level arrays raise ValueError
                self.assertIsInstance(found, list)


if __name__ == "__main__":
    unittest.main()
