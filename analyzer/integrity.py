"""Create and verify SHA-256 hashes for CyberTrap evidence."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


PROJECT_FOLDER = Path(__file__).resolve().parent.parent
MANIFEST_FILE = PROJECT_FOLDER / "evidence_manifest.json"

# These folders hold logs and a snapshot of Cowrie downloads.
EVIDENCE_FOLDERS = ["logs", "downloads"]


def sha256_file(file_path):
    """Calculate a file's SHA-256 hash in small chunks."""
    digest = hashlib.sha256()

    with file_path.open("rb") as evidence_file:
        while True:
            chunk = evidence_file.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def find_evidence_files():
    """Find evidence files while ignoring the .gitignore placeholder."""
    files = []

    for folder_name in EVIDENCE_FOLDERS:
        folder = PROJECT_FOLDER / folder_name

        if not folder.is_dir():
            continue

        for path in sorted(folder.rglob("*")):
            if (
                path.is_file()
                and not path.is_symlink()
                and path.name != ".gitignore"
            ):
                files.append(path)

    return files


def create_manifest():
    """Save a new baseline for currently available evidence files."""
    hashes = {}

    for path in find_evidence_files():
        relative_path = path.relative_to(PROJECT_FOLDER).as_posix()
        hashes[relative_path] = sha256_file(path)

    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "files": hashes,
    }

    with MANIFEST_FILE.open("w", encoding="utf-8") as manifest_file:
        json.dump(manifest, manifest_file, indent=2)

    return manifest


def verify_manifest():
    """Compare current files with the saved baseline."""
    with MANIFEST_FILE.open("r", encoding="utf-8") as manifest_file:
        manifest = json.load(manifest_file)

    expected_files = manifest["files"]
    current_files = {
        path.relative_to(PROJECT_FOLDER).as_posix(): path
        for path in find_evidence_files()
    }

    results = []

    for relative_path, expected_hash in expected_files.items():
        path = current_files.get(relative_path)

        if path is None:
            status = "Missing"
            current_hash = None
        else:
            current_hash = sha256_file(path)
            status = (
                "Verified" if current_hash == expected_hash else "Modified"
            )

        results.append(
            {
                "file": relative_path,
                "status": status,
                "baseline_sha256": expected_hash,
                "current_sha256": current_hash,
            }
        )

    # New files were not present when the baseline was created.
    for relative_path in sorted(set(current_files) - set(expected_files)):
        results.append(
            {
                "file": relative_path,
                "status": "New",
                "baseline_sha256": None,
                "current_sha256": sha256_file(current_files[relative_path]),
            }
        )

    return manifest, results