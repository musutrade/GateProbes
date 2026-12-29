"""Classification routes affected plugins and never passes unknown scope."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import classify

REGISTRY = {
    "schema": "gateprobes-plugin-registry/v1",
    "languages": ["rust", "python", "typescript"],
    "runners": {
        "linux": {"runner": "ubuntu-24.04", "suffix": "", "asset": "collector-linux"},
    },
    "plugins": {
        "typescript-risk": {
            "path": "plugins/typescript-risk",
            "language": "typescript",
            "toolchains": ["typescript"],
            "platforms": ["linux"],
            "entries": {"install": "npm ci", "test": "npm test",
                        "contract": "npm run test:core", "package": "npm pack"},
            "protocols": ["protocol/collector-protocol.schema.json"],
        },
        "sample-rust": {
            "path": "plugins/sample-rust",
            "language": "rust",
            "toolchains": ["rust"],
            "platforms": ["linux"],
            "entries": {"install": "cargo build", "test": "cargo test",
                        "contract": "python3 contract.py", "package": "cargo build"},
            "protocols": ["protocol/collector-protocol.schema.json"],
        },
    },
}


class ClassifyTests(unittest.TestCase):
    def test_runtime_importer_real_registry_uses_dedicated_ci_route(self):
        root = Path(__file__).resolve().parents[3]
        registry = classify.load_registry(root)
        result = classify.classify(["plugins/runtime-importer/plugin.json"], registry)
        self.assertEqual(result["plugins"], ["runtime-importer"])
        self.assertEqual(result["matrix"], {"include": []})
        self.assertTrue(result["selection"]["run_light"])
        self.assertFalse(result["selection"]["run_plugins"])
        registry["plugins"]["runtime-importer"]["dedicated_ci"] = "unknown-route"
        with self.assertRaisesRegex(ValueError, "unknown dedicated"):
            classify.classify(["plugins/runtime-importer/plugin.json"], registry)

    def test_active_registry_excludes_retired_plugins(self):
        root = Path(__file__).resolve().parents[3]
        registry = classify.load_registry(root)
        self.assertEqual(set(registry["plugins"]), {
            "typescript-risk", "http-json-contract", "rust-source-risk",
            "postgres-service", "github-check", "onboarding-presets",
            "github-actions", "operator-lifecycle", "runtime-importer",
            "docker-lifecycle", "podman-lifecycle", "rust-lean-formal",
        })
        for retired in ("rust-native-plugin", "rust-native-driver", "rust-measure",
                        "docker-runtime", "docker-readiness"):
            self.assertNotIn(retired, registry["plugins"])

    def test_companion_and_nested_plugin_parent_classify_to_their_plugins(self):
        sample = json.loads(json.dumps(REGISTRY))
        sample["plugins"]["sample-rust"]["path"] = "plugins/sample-rust/native"
        sample["plugins"]["sample-rust"]["companions"] = ["plugins/sample-companion"]

        companion = classify.classify(["plugins/sample-companion/src/main.rs"], sample)
        self.assertEqual(companion["classes"],
                         {"docs": False, "plugin": True, "shared": False, "unknown": False})
        self.assertEqual(companion["plugins"], ["sample-rust"])
        self.assertTrue(companion["selection"]["run_plugins"])

        parent = classify.classify(["plugins/sample-rust/plugin.json"], sample)
        self.assertEqual(parent["classes"],
                         {"docs": False, "plugin": True, "shared": False, "unknown": False})
        self.assertEqual(parent["plugins"], ["sample-rust"])
        self.assertTrue(parent["selection"]["run_plugins"])

    def test_pure_documentation_runs_light_checks_only(self):
        result = classify.classify(["docs/README.md", "README.md"], REGISTRY)
        self.assertEqual(result["classes"],
                         {"docs": True, "plugin": False, "shared": False, "unknown": False})
        self.assertTrue(result["selection"]["run_light"])
        self.assertFalse(result["selection"]["run_plugins"])
        self.assertEqual(result["matrix"], {"include": []})

    def test_plugin_change_runs_only_that_plugin(self):
        result = classify.classify(["plugins/typescript-risk/measure.cjs"], REGISTRY)
        self.assertEqual(result["plugins"], ["typescript-risk"])
        self.assertEqual(result["matrix"]["include"],
                         [{"plugin": "typescript-risk", "language": "typescript",
                           "path": "plugins/typescript-risk", "toolchains": ["typescript"],
                           "platform": "linux", "runs_on": "ubuntu-24.04",
                           "asset": "collector-linux", "suffix": "",
                           "entries": {"install": "npm ci", "test": "npm test",
                                       "contract": "npm run test:core",
                                       "package": "npm pack"}}])
        self.assertTrue(result["selection"]["run_light"])
        self.assertTrue(result["selection"]["run_plugins"])

    def test_rename_classifies_both_source_and_target(self):
        paths = classify.parse_name_status(
            "R100\tplugins/typescript-risk/README.md\tdocs/plugin-notes.md\n"
            "M\ttools/ci/classify.py\n")
        self.assertEqual(paths, ["plugins/typescript-risk/README.md", "docs/plugin-notes.md",
                                 "tools/ci/classify.py"])
        result = classify.classify(
            ["plugins/typescript-risk/README.md", "docs/plugin-notes.md"], REGISTRY)
        self.assertTrue(result["classes"]["plugin"])
        self.assertTrue(result["classes"]["docs"])
        self.assertEqual(result["plugins"], ["typescript-risk"])

    def test_source_moved_into_docs_is_unknown_not_documentation(self):
        result = classify.classify(["plugins/typescript-risk/measure.cjs", "docs/measure.cjs"],
                                   REGISTRY)
        self.assertTrue(result["classes"]["plugin"])
        self.assertTrue(result["classes"]["unknown"])
        self.assertEqual(result["plugins"], ["sample-rust", "typescript-risk"])

    def test_registered_protocol_change_affects_its_plugins_only(self):
        result = classify.classify(["protocol/collector-protocol.schema.json"], REGISTRY)
        self.assertEqual(result["plugins"], ["sample-rust", "typescript-risk"])
        languages = sorted(row["language"] for row in result["matrix"]["include"])
        self.assertEqual(languages, ["rust", "typescript"])

    def test_unregistered_shared_change_affects_all_plugins(self):
        result = classify.classify(["tools/ci/classify.py"], REGISTRY)
        self.assertEqual(result["plugins"], ["sample-rust", "typescript-risk"])

    def test_unknown_path_and_empty_change_fall_back_conservative(self):
        for paths in ([], ["new/tool.xyz"]):
            with self.subTest(paths=paths):
                result = classify.classify(paths, REGISTRY)
                self.assertTrue(result["classes"]["unknown"], paths)
                self.assertEqual(result["plugins"], ["sample-rust", "typescript-risk"])

    def test_load_registry_rejects_unknown_platforms_and_runner_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plugins").mkdir()
            path = root / "plugins" / "registry.json"
            base = {
                "schema": "gateprobes-plugin-registry/v1",
                "languages": ["rust"],
                "runners": {"linux": {"runner": "ubuntu-24.04", "suffix": "", "asset": "a", "target": "x86_64-unknown-linux-gnu"}},
                "plugins": {"x": {"path": "plugins/x", "language": "rust",
                                  "toolchains": ["rust"], "platforms": ["beos"],
                                  "rust_toolchain": "stable", "rust_components": "rustfmt",
                                  "cargo_checks": True,
                                  "entries": {"install": "i", "test": "t",
                                              "contract": "c", "package": "p"}}},
            }
            path.write_text(json.dumps(base))
            with self.assertRaisesRegex(ValueError, "unknown platform"):
                classify.load_registry(root)
            base["plugins"]["x"]["platforms"] = ["linux"]
            base["runners"]["linux"] = {"runner": "ubuntu-24.04", "asset": "a"}
            path.write_text(json.dumps(base))
            with self.assertRaisesRegex(ValueError, "missing suffix"):
                classify.load_registry(root)

    def test_load_registry_rejects_incomplete_or_unknown_languages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plugins").mkdir()
            path = root / "plugins" / "registry.json"
            path.write_text(json.dumps({"schema": "other", "languages": [], "plugins": {}}))
            with self.assertRaisesRegex(ValueError, "schema"):
                classify.load_registry(root)
            path.write_text(json.dumps({
                "schema": "gateprobes-plugin-registry/v1",
                "languages": ["typescript"],
                "runners": {"linux": {"runner": "ubuntu-24.04", "suffix": "", "asset": "a", "target": "x86_64-unknown-linux-gnu"}},
                "plugins": {"x": {"path": "plugins/x", "language": "rust",
                                  "entries": {"test": "t", "package": "p"}}},
            }))
            with self.assertRaisesRegex(ValueError, "language"):
                classify.load_registry(root)


if __name__ == "__main__":
    unittest.main()
