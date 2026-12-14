# hashmanifest

Generate a SHA-256 manifest for a directory, then verify later that
nothing in it was modified, deleted, or added. Pure Python standard
library — no dependencies, Python 3.9+.

Useful for checking backups, release artifacts, dataset snapshots, or
any folder you want to prove is byte-for-byte unchanged.

## Usage

Create a manifest:

```bash
python3 hashmanifest.py generate ./my-folder -o manifest.json
# Wrote manifest.json: 42 file(s), 1048576 byte(s).
```

Without `-o`, the manifest JSON is printed to stdout, so you can pipe
or redirect it yourself:

```bash
python3 hashmanifest.py generate ./my-folder > manifest.json
```

Verify a directory against a manifest:

```bash
python3 hashmanifest.py verify ./my-folder manifest.json
# OK: 42 file(s) verified, no differences.
```

If something changed, each difference is listed and the exit code is 1:

```
MODIFIED: docs/readme.txt
MISSING: data/old.csv
ADDED: notes/scratch.txt
FAILED: 1 modified, 1 missing, 1 added (42 file(s) in manifest).
```

### JSON output

Both subcommands accept `--json` for scripting:

```bash
python3 hashmanifest.py generate ./my-folder -o manifest.json --json
# {"ok": true, "output": "manifest.json", "file_count": 42, "total_size": 1048576}

python3 hashmanifest.py verify ./my-folder manifest.json --json
# {
#   "ok": false,
#   "checked": 42,
#   "modified": ["docs/readme.txt"],
#   "missing": ["data/old.csv"],
#   "added": ["notes/scratch.txt"]
# }
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success; for `verify`, the directory matches the manifest exactly |
| 1 | Verification failed — modified, missing, or added files were found |
| 2 | Usage or I/O error (e.g. directory or manifest not found, malformed manifest) |

## Manifest format

```json
{
  "version": 1,
  "algorithm": "sha256",
  "created_at": "2026-12-14T00:00:00+00:00",
  "file_count": 2,
  "total_size": 262,
  "files": [
    {"path": "a.txt", "size": 6, "sha256": "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"},
    {"path": "sub/b.bin", "size": 256, "sha256": "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880"}
  ]
}
```

Paths are relative to the scanned directory and always use `/`
separators, so a manifest created on one machine verifies on another.
Entries are sorted by path, making manifests stable and diff-friendly.

Notes:

- If the manifest file itself lives inside the scanned directory, it
  is automatically excluded from both `generate` and `verify`.
- Only regular files are hashed. Symlinks are not followed (a linked
  file or directory is skipped), so a manifest never silently pulls
  in content from outside the tree.
- Empty directories are not recorded; only files are tracked.
- Manifests are validated on load: absolute paths, `..` traversal,
  duplicate entries, and malformed hashes are rejected.

## Python API

```python
from hashmanifest import generate_manifest, verify_manifest, write_manifest, load_manifest

manifest = generate_manifest("my-folder")
write_manifest(manifest, "manifest.json")

result = verify_manifest("my-folder", load_manifest("manifest.json"))
if not result.ok:
    print("modified:", result.modified)
    print("missing:", result.missing)
    print("added:", result.added)
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
