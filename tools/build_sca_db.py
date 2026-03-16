"""Build SCA CVE database from OSV data.

Usage:
  1. Download OSV data:  codebuster rules update-sca
     (or manually download ZIPs from osv-vulnerabilities.storage.googleapis.com)
  2. Build DB: python -m tools.build_sca_db --source ~/.codebuster/data/osv --output ~/.codebuster/data/sca.db

Creates a SQLite database with all known vulnerabilities indexed
by ecosystem and package name for fast offline lookup.
"""

import sys
import json
import sqlite3
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          TEXT NOT NULL,
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,
    severity    TEXT,
    cvss        REAL,
    cwe         TEXT,
    title       TEXT,
    description TEXT,
    affected    TEXT,      -- JSON: version ranges
    fixed       TEXT,      -- first fixed version
    references  TEXT,      -- JSON: list of URLs
    published   TEXT,
    modified    TEXT,
    PRIMARY KEY (id, ecosystem, package)
);

CREATE INDEX IF NOT EXISTS idx_vuln_pkg ON vulnerabilities(ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_vuln_id ON vulnerabilities(id);
CREATE INDEX IF NOT EXISTS idx_vuln_sev ON vulnerabilities(severity);
"""


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0:
        return "LOW"
    return "MEDIUM"


def process_osv_file(filepath: Path):
    """Parse a single OSV JSON file and yield (rows)."""
    try:
        data = json.loads(filepath.read_text(encoding="utf-8"))
    except Exception:
        return

    vuln_id = data.get("id", "")
    summary = data.get("summary", "")
    details = data.get("details", "")
    published = data.get("published", "")
    modified = data.get("modified", "")

    # Extract CVSS
    cvss = 0.0
    severity_str = "MEDIUM"
    for sev in data.get("severity", []):
        if sev.get("type") == "CVSS_V3":
            score_str = sev.get("score", "")
            try:
                # CVSS vector string — extract base score from the end
                if "/" in score_str:
                    # It's a vector string, not a score
                    pass
                else:
                    cvss = float(score_str)
                    severity_str = severity_from_cvss(cvss)
            except ValueError:
                pass

    # Database-specific severity
    db_specific = data.get("database_specific", {})
    sev_from_db = db_specific.get("severity")
    if sev_from_db:
        severity_str = sev_from_db.upper()

    # CWE
    cwes = db_specific.get("cwe_ids", [])
    cwe = cwes[0] if cwes else ""

    # References
    refs = [r.get("url", "") for r in data.get("references", []) if r.get("url")]

    # Affected packages
    for affected in data.get("affected", []):
        pkg = affected.get("package", {})
        ecosystem = pkg.get("ecosystem", "")
        package_name = pkg.get("name", "")

        if not ecosystem or not package_name:
            continue

        # Version ranges
        ranges = affected.get("ranges", [])
        versions = affected.get("versions", [])
        fixed_version = ""

        range_info = []
        for r in ranges:
            events = r.get("events", [])
            for event in events:
                if "fixed" in event:
                    fixed_version = event["fixed"]
                range_info.append(event)

        yield {
            "id": vuln_id,
            "ecosystem": ecosystem,
            "package": package_name,
            "severity": severity_str,
            "cvss": cvss,
            "cwe": cwe,
            "title": summary[:500],
            "description": details[:2000],
            "affected": json.dumps({"ranges": range_info, "versions": versions[:50]}),
            "fixed": fixed_version,
            "references": json.dumps(refs[:5]),
            "published": published,
            "modified": modified,
        }


def build_db(source_dir: Path, output_db: Path):
    """Walk all OSV JSON files and build SQLite database."""
    output_db.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(output_db))
    conn.executescript(DB_SCHEMA)

    total = 0
    ecosystems = set()

    for json_file in sorted(source_dir.rglob("*.json")):
        for row in process_osv_file(json_file):
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO vulnerabilities
                       (id, ecosystem, package, severity, cvss, cwe, title, description,
                        affected, fixed, references, published, modified)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (row["id"], row["ecosystem"], row["package"], row["severity"],
                     row["cvss"], row["cwe"], row["title"], row["description"],
                     row["affected"], row["fixed"], row["references"],
                     row["published"], row["modified"])
                )
                ecosystems.add(row["ecosystem"])
                total += 1
            except Exception:
                continue

        # Commit periodically
        if total % 5000 == 0:
            conn.commit()

    conn.commit()

    # Print stats
    cursor = conn.execute("SELECT ecosystem, COUNT(*) FROM vulnerabilities GROUP BY ecosystem")
    print("\nVulnerabilities by ecosystem:")
    for eco, count in cursor:
        print(f"  {eco}: {count:,}")

    print(f"\nTotal: {total:,} vulnerability entries")
    print(f"Database: {output_db} ({output_db.stat().st_size / 1024 / 1024:.1f} MB)")

    conn.close()


def main():
    parser = argparse.ArgumentParser(description="Build SCA SQLite database from OSV data")
    parser.add_argument("--source", default=str(Path.home() / ".codebuster" / "data" / "osv"),
                        help="OSV data directory")
    parser.add_argument("--output", default=str(Path.home() / ".codebuster" / "data" / "sca.db"),
                        help="Output SQLite database path")
    args = parser.parse_args()

    source = Path(args.source)
    if not source.exists():
        print(f"ERROR: OSV data not found at {source}")
        print("Run 'codebuster rules update-sca' first to download the data")
        sys.exit(1)

    print(f"Building SCA database from {source}...")
    build_db(source, Path(args.output))


if __name__ == "__main__":
    main()
