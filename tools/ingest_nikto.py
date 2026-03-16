"""Ingest Nikto scan database into Codebuster DAST YAML packs.

Usage:
  1. Clone https://github.com/sullo/nikto
  2. Run: python -m tools.ingest_nikto --source /path/to/nikto --output rules/dast/nikto_full.yaml

Reads Nikto's db_tests file and converts each entry into a
Codebuster DAST path check.
"""

import sys
import csv
import argparse
from pathlib import Path
from io import StringIO

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
    print("ERROR: pyyaml required. pip install pyyaml")
    sys.exit(1)


def ingest(source_dir: Path, output_file: Path, max_entries: int = 0):
    """Convert Nikto db_tests to Codebuster YAML."""
    # Find db_tests
    candidates = [
        source_dir / "program" / "databases" / "db_tests",
        source_dir / "databases" / "db_tests",
        source_dir / "db_tests",
    ]
    db_file = None
    for c in candidates:
        if c.exists():
            db_file = c
            break

    if not db_file:
        print(f"ERROR: Nikto db_tests not found in {source_dir}")
        sys.exit(1)

    content = db_file.read_text(encoding="utf-8", errors="ignore")
    paths = []
    total = 0

    for line in content.split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("\""):
            continue

        # Nikto db_tests format is CSV-like with fields:
        # Test-ID, OSVDB-ID, Server, URI, HTTP Method, Match1, Match-OR, Match-AND, Fail1, Fail-OR, Summary, Headers, Data
        parts = line.split('","')
        if len(parts) < 11:
            # Try comma-split
            parts = line.split(",")
        if len(parts) < 6:
            continue

        # Clean up quotes
        parts = [p.strip().strip('"') for p in parts]

        test_id = parts[0] if len(parts) > 0 else ""
        uri = parts[3] if len(parts) > 3 else ""
        method = parts[4] if len(parts) > 4 else "GET"
        summary = parts[10] if len(parts) > 10 else ""

        if not uri or not uri.startswith("/"):
            continue

        # Determine severity from content
        sev = "MEDIUM"
        summary_lower = summary.lower()
        if any(w in summary_lower for w in ["password", "credential", "secret", "key", "token", "backup"]):
            sev = "HIGH"
        if any(w in summary_lower for w in ["rce", "remote code", "shell", "admin", "root"]):
            sev = "CRITICAL"
        if any(w in summary_lower for w in ["version", "banner", "header"]):
            sev = "LOW"

        paths.append({
            "id": f"NIKTO-{test_id}",
            "path": uri,
            "method": method.upper() if method else "GET",
            "sev": sev,
            "title": summary[:120] if summary else f"Nikto check {test_id}",
            "desc": summary,
            "cwe": "CWE-200",
            "owasp": "A05:2021-Security Misconfiguration",
            "tags": ["nikto"],
        })
        total += 1

        if max_entries and total >= max_entries:
            break

    # Write output
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as f:
        yaml.dump({"paths": paths}, f, default_flow_style=False, allow_unicode=True, sort_keys=False)

    print(f"Converted {total} Nikto checks to {output_file}")


def main():
    parser = argparse.ArgumentParser(description="Ingest Nikto DB into Codebuster YAML")
    parser.add_argument("--source", required=True, help="Path to cloned nikto repo")
    parser.add_argument("--output", default="rules/dast/nikto_full.yaml", help="Output YAML file")
    parser.add_argument("--max", type=int, default=0, help="Max entries (0 = all)")
    args = parser.parse_args()

    ingest(Path(args.source), Path(args.output), args.max)


if __name__ == "__main__":
    main()
