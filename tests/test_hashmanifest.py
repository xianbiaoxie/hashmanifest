"""Tests for hashmanifest. Run: python3 -m unittest discover -s tests -v"""

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hashmanifest import (  # noqa: E402
    ManifestError,
    generate_manifest,
    hash_file,
    load_manifest,
    main,
    verify_manifest,
    write_manifest,
)


class HashManifestTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "data"
        (self.root / "sub").mkdir(parents=True)
        (self.root / "a.txt").write_text("hello\n", encoding="utf-8")
        (self.root / "sub" / "b.bin").write_bytes(bytes(range(256)))
        (self.root / "empty.txt").write_bytes(b"")

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()


class TestGenerate(HashManifestTestCase):
    def test_entries_have_relative_path_size_and_hash(self):
        manifest = generate_manifest(self.root)
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["algorithm"], "sha256")
        self.assertEqual(manifest["file_count"], 3)
        by_path = {e["path"]: e for e in manifest["files"]}
        self.assertEqual(set(by_path), {"a.txt", "empty.txt", "sub/b.bin"})
        self.assertEqual(by_path["a.txt"]["size"], 6)
        self.assertEqual(
            by_path["a.txt"]["sha256"],
            hashlib.sha256(b"hello\n").hexdigest(),
        )
        self.assertEqual(
            by_path["empty.txt"]["sha256"], hashlib.sha256(b"").hexdigest()
        )
        self.assertEqual(manifest["total_size"], 6 + 256)
        # Entries are sorted by path for stable, diff-friendly output.
        paths = [e["path"] for e in manifest["files"]]
        self.assertEqual(paths, sorted(paths))

    def test_empty_directory(self):
        empty = Path(self._tmp.name) / "empty-dir"
        empty.mkdir()
        manifest = generate_manifest(empty)
        self.assertEqual(manifest["files"], [])
        self.assertTrue(verify_manifest(empty, manifest).ok)

    def test_hash_file_matches_hashlib(self):
        self.assertEqual(
            hash_file(self.root / "sub" / "b.bin"),
            hashlib.sha256(bytes(range(256))).hexdigest(),
        )

    def test_manifest_inside_root_is_excluded(self):
        manifest_path = self.root / "manifest.json"
        code, _, _ = self.run_cli(
            ["generate", str(self.root), "-o", str(manifest_path)]
        )
        self.assertEqual(code, 0)
        manifest = load_manifest(manifest_path)
        self.assertNotIn(
            "manifest.json", {e["path"] for e in manifest["files"]}
        )
        # And verify passes even though the manifest sits in the tree.
        code, out, _ = self.run_cli(
            ["verify", str(self.root), str(manifest_path)]
        )
        self.assertEqual(code, 0, out)


class TestVerify(HashManifestTestCase):
    def test_verify_passes_when_unchanged(self):
        manifest = generate_manifest(self.root)
        result = verify_manifest(self.root, manifest)
        self.assertTrue(result.ok)
        self.assertEqual(result.checked, 3)
        self.assertEqual(result.modified, ())
        self.assertEqual(result.missing, ())
        self.assertEqual(result.added, ())

    def test_tampered_file_is_detected(self):
        manifest = generate_manifest(self.root)
        # Same length, different content: size alone would miss this.
        (self.root / "a.txt").write_text("HELLO\n", encoding="utf-8")
        result = verify_manifest(self.root, manifest)
        self.assertFalse(result.ok)
        self.assertEqual(result.modified, ("a.txt",))
        self.assertEqual(result.missing, ())
        self.assertEqual(result.added, ())

    def test_missing_and_added_files_are_detected(self):
        manifest = generate_manifest(self.root)
        (self.root / "sub" / "b.bin").unlink()
        (self.root / "new.txt").write_text("surprise", encoding="utf-8")
        result = verify_manifest(self.root, manifest)
        self.assertFalse(result.ok)
        self.assertEqual(result.missing, ("sub/b.bin",))
        self.assertEqual(result.added, ("new.txt",))
        self.assertEqual(result.modified, ())

    def test_malformed_manifest_is_rejected(self):
        for bad in (
            {"version": 99, "algorithm": "sha256", "files": []},
            {"version": 1, "algorithm": "md5", "files": []},
            {"version": 1, "algorithm": "sha256", "files": [
                {"path": "../escape.txt", "size": 1, "sha256": "0" * 64}]},
            {"version": 1, "algorithm": "sha256", "files": [
                {"path": "a.txt", "size": 1, "sha256": "not-a-hash"}]},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ManifestError):
                    verify_manifest(self.root, bad)


class TestCli(HashManifestTestCase):
    def test_generate_to_stdout_is_json(self):
        code, out, _ = self.run_cli(["generate", str(self.root), "--json"])
        self.assertEqual(code, 0)
        manifest = json.loads(out)
        self.assertEqual(manifest["file_count"], 3)

    def test_generate_with_output_and_json_summary(self):
        manifest_path = Path(self._tmp.name) / "manifest.json"
        code, out, _ = self.run_cli(
            ["generate", str(self.root), "-o", str(manifest_path), "--json"]
        )
        self.assertEqual(code, 0)
        summary = json.loads(out)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["file_count"], 3)
        self.assertEqual(load_manifest(manifest_path)["file_count"], 3)

    def test_verify_json_output_and_exit_codes(self):
        manifest_path = Path(self._tmp.name) / "manifest.json"
        write_manifest(generate_manifest(self.root), manifest_path)

        code, out, _ = self.run_cli(
            ["verify", str(self.root), str(manifest_path), "--json"]
        )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["ok"])

        (self.root / "a.txt").write_text("tampered!", encoding="utf-8")
        code, out, _ = self.run_cli(
            ["verify", str(self.root), str(manifest_path), "--json"]
        )
        self.assertEqual(code, 1)  # verification failed
        report = json.loads(out)
        self.assertFalse(report["ok"])
        self.assertEqual(report["modified"], ["a.txt"])

    def test_verify_human_output(self):
        manifest_path = Path(self._tmp.name) / "manifest.json"
        write_manifest(generate_manifest(self.root), manifest_path)
        (self.root / "empty.txt").unlink()
        code, out, _ = self.run_cli(
            ["verify", str(self.root), str(manifest_path)]
        )
        self.assertEqual(code, 1)
        self.assertIn("MISSING: empty.txt", out)

    def test_missing_directory_is_error_exit_2(self):
        code, _, err = self.run_cli(
            ["generate", str(Path(self._tmp.name) / "nope")]
        )
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
