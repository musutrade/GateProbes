"""Independent offline distribution tests for the standalone runtime importer.

Exercises the 0.7.0 archive layout, deterministic packaging, SBOM integrity,
fail-closed source validation, classifier routing, and workflow wiring without
requiring external network or retired 0.1.0 docker-runtime assets.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/release"))
sys.path.insert(0, str(ROOT / "tools/ci"))

import classify as ci_classify  # noqa: E402
import importer_core_podman  # noqa: E402
import package_importer  # noqa: E402
import package_workload  # noqa: E402
import plugin_release  # noqa: E402

PREFIX = "gateprobes-runtime-importer-0.7.0"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class DistributionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="runtime-importer-package-")
        cls.out1 = Path(cls.temporary.name) / "out1"
        cls.out2 = Path(cls.temporary.name) / "out2"
        cls.out1.mkdir()
        cls.out2.mkdir()
        cls.archive = package_importer.build(ROOT, cls.out1)
        cls.archive2 = package_importer.build(ROOT, cls.out2)
        cls.sbom = Path(str(cls.archive) + ".sbom.cdx.json")
        cls.sbom2 = Path(str(cls.archive2) + ".sbom.cdx.json")
        cls.files = package_importer.members(ROOT, "0.7.0")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def clone_repo(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        temporary = tempfile.TemporaryDirectory(prefix="runtime-importer-source-")
        root = Path(temporary.name) / "repo"
        root.mkdir()
        shutil.copy2(ROOT / "LICENSE", root / "LICENSE")
        shutil.copytree(ROOT / "plugins/runtime-importer", root / "plugins/runtime-importer")
        shutil.copytree(ROOT / "tools/runtime_import", root / "tools/runtime_import")
        return temporary, root

    def test_manifest_and_pins_are_exact(self):
        identity = plugin_release.resolve("runtime-importer", ROOT)
        self.assertEqual(identity["tag"], "runtime-importer-v0.7.0")
        self.assertEqual(identity["archive"], PREFIX + ".tar.gz")
        manifest = json.loads(self.files["plugins/runtime-importer/plugin.json"])
        self.assertEqual(manifest["version"], "0.7.0")
        self.assertEqual(manifest["core_versions"], ["0.13.0", "0.14.1"])
        self.assertEqual(manifest["runtime_tag"], "podman-lifecycle-v0.3.0")
        pin = importer_core_podman.contract(ROOT)
        self.assertEqual(pin["release"], "v0.14.1")
        self.assertEqual(pin["source_commit"], "c22a12e25a5ea6f617d4afb9dd4e2410dc14f267")
        runtime = json.loads(self.files["tools/runtime_import/release-pin-podman.json"])
        self.assertEqual(runtime["tag"], "podman-lifecycle-v0.3.0")

    def test_archive_layout_modes_and_no_payload(self):
        expected_names = sorted(f"{PREFIX}/{name}" for name in package_importer.NAMES)
        with tarfile.open(self.archive) as stream:
            members = stream.getmembers()
            self.assertEqual([member.name for member in members], expected_names)
            for member in members:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o644)
                self.assertEqual(member.mtime, 0)
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertFalse(member.issym() or member.islnk() or member.pax_headers)
        self.assertFalse(any("gateprobes-podman-lifecycle" in name or "harness-gate" in name
                             for name in expected_names))
        self.assertFalse(any("__pycache__" in name or name.endswith(".pyc") for name in expected_names))

    def test_deterministic_archive_and_sbom(self):
        self.assertEqual(self.archive.read_bytes(), self.archive2.read_bytes())
        self.assertEqual(self.sbom.read_bytes(), self.sbom2.read_bytes())

    def test_sbom_identity_components_and_hashes(self):
        value = json.loads(self.sbom.read_text())
        self.assertEqual(value["bomFormat"], "CycloneDX")
        self.assertEqual(value["specVersion"], "1.5")
        self.assertEqual(value["metadata"]["component"],
                         {"type": "application", "name": "runtime-importer", "version": "0.7.0"})
        rows = {row["name"]: row for row in value["components"] if row["type"] == "file"}
        self.assertEqual(set(rows), set(package_importer.NAMES))
        for name, data in self.files.items():
            self.assertEqual(rows[name]["hashes"], [{"alg": "SHA-256", "content": sha(data)}])

    def test_unsafe_source_paths_are_refused(self):
        for path in ("../escape", "/absolute", "plugins/../LICENSE", "plugins/runtime-importer/../core-pin-podman.json"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                package_workload.checked_file(ROOT, path)

    def test_source_member_symlink_and_missing_member_fail(self):
        temporary, root = self.clone_repo()
        self.addCleanup(temporary.cleanup)
        target = root / "LICENSE"
        target.unlink()
        target.symlink_to(root / "plugins/runtime-importer/README.md")
        with self.assertRaises(ValueError):
            package_importer.members(root, "0.7.0")

        temporary2, root2 = self.clone_repo()
        self.addCleanup(temporary2.cleanup)
        (root2 / "plugins/runtime-importer/README.md").unlink()
        with self.assertRaises(ValueError):
            package_importer.members(root2, "0.7.0")

    def test_wrong_manifest_and_core_pin_fail_before_build(self):
        temporary, root = self.clone_repo()
        self.addCleanup(temporary.cleanup)
        manifest = root / "plugins/runtime-importer/plugin.json"
        value = json.loads(manifest.read_text())
        value["version"] = "9.9.9"
        manifest.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            package_importer.members(root, "0.7.0")

        temporary2, root2 = self.clone_repo()
        self.addCleanup(temporary2.cleanup)
        core_pin = root2 / "plugins/runtime-importer/core-pin-podman.json"
        value = json.loads(core_pin.read_text())
        value["sha256"] = "0" * 64
        core_pin.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            package_importer.members(root2, "0.7.0")

    def test_core_pin_fails_before_exec(self):
        temporary = tempfile.TemporaryDirectory(prefix="runtime-importer-core-")
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        (directory / "bin").mkdir()
        (directory / "bin/harness-gate-linux-amd64").write_bytes(b"not the pinned Core")
        with mock.patch.object(importer_core_podman.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                importer_core_podman.verify(directory, ROOT)
            run.assert_not_called()

    def test_production_install_import_is_adjacent_only(self):
        text = (ROOT / "tools/runtime_import/install.py").read_text()
        self.assertIn("spec_from_file_location", text)
        self.assertIn('with_name("preflight.py")', text)
        self.assertNotIn("\nimport preflight\n", text)

    def test_classifier_excludes_dedicated_importer_from_generic_matrix(self):
        registry = ci_classify.load_registry(ROOT)
        result = ci_classify.classify(["plugins/runtime-importer/plugin.json"], registry)
        self.assertEqual(result["plugins"], ["runtime-importer"])
        self.assertFalse(result["selection"]["run_plugins"])
        self.assertEqual(result["matrix"], {"include": []})

        mixed = ci_classify.classify([
            "plugins/runtime-importer/plugin.json",
            "plugins/github-check/plugin.json",
        ], registry)
        self.assertEqual([row["plugin"] for row in mixed["matrix"]["include"]], ["github-check"])
        self.assertTrue(mixed["selection"]["run_plugins"])

    def test_collector_release_uses_conditional_importer_core(self):
        text = (ROOT / ".github/workflows/collector-release.yml").read_text()
        self.assertIn("'runtime-importer-v*'", text)
        self.assertIn("Fetch and verify importer-specific released inputs", text)
        self.assertIn("if: needs.policy.outputs.plugin == 'runtime-importer'", text)
        self.assertIn("if: needs.policy.outputs.plugin != 'runtime-importer'", text)
        self.assertLess(text.index("Fetch and verify importer-specific released inputs"),
                        text.index("Fetch and verify the pinned released Core contract"))

    def test_package_plugin_importer_branch_precedes_global_pin(self):
        text = (ROOT / "tools/release/package_plugin.py").read_text()
        self.assertIn('if args.plugin == "runtime-importer":', text)
        self.assertLess(text.index('if args.plugin == "runtime-importer":'),
                        text.index("contract = pinned_core.verify(core)"))
        self.assertIn("from importer_core_podman import verify", text)


if __name__ == "__main__":
    unittest.main()
