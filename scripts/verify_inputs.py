"""Verify cached research inputs against recorded SHA-256 hashes."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    manifest = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8"))

    failures = 0

    for entry in manifest["files"]:
        path = ROOT / entry["path"]

        if not path.is_file():
            print(f"MISSING: {entry['path']}")
            failures += 1
            continue

        digest = hashlib.sha256(path.read_bytes()).hexdigest()

        if digest != entry["sha256"] or path.stat().st_size != entry["bytes"]:
            print(f"MISMATCH: {entry['path']}")
            failures += 1
            continue

        print(f"VERIFIED: {entry['path']}")

    print(
        f"\nVerified {len(manifest['files']) - failures}"
        f"/{len(manifest['files'])} input files"
    )

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
