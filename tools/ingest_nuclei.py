"""Ingest official Nuclei templates into Codebuster YAML packs.

Usage:
  1. Clone https://github.com/projectdiscovery/nuclei-templates
  2. Run: python -m tools.ingest_nuclei --source /path/to/nuclei-templates --output rules/nuclei/

Walks all *.yaml template files and converts them to Codebuster's
template format, organized by category.
"""

import sys
import re
import argparse
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
    print("ERROR: pyyaml required. pip install pyyaml")
    sys.exit(1)


SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def convert_template(nuclei_tpl: dict, source_file: str) -> dict:
    """Convert a Nuclei template to Codebuster format."""
    tpl_id = nuclei_tpl.get("id", "")
    info = nuclei_tpl.get("info", {})
    name = info.get("name", tpl_id)
    severity = info.get("severity", "medium")
    tags_str = info.get("tags", "")
    if isinstance(tags_str, str):
        tags = [t.strip() for t in tags_str.split(",") if t.strip()]
    else:
        tags = tags_str if isinstance(tags_str, list) else []

    classification = info.get("classification", {})
    cve_id = classification.get("cve-id") or info.get("cve-id")
    cwe_id = classification.get("cwe-id")
    if isinstance(cwe_id, list):
        cwe_id = cwe_id[0] if cwe_id else ""

    # Extract HTTP requests
    http_list = nuclei_tpl.get("http") or nuclei_tpl.get("requests") or []
    if not isinstance(http_list, list):
        http_list = [http_list]

    requests = []
    for http_block in http_list:
        if not isinstance(http_block, dict):
            continue

        method = http_block.get("method", "GET")
        if isinstance(method, list):
            method = method[0] if method else "GET"

        paths = http_block.get("path") or ["/"]
        if isinstance(paths, str):
            paths = [paths]

        headers = http_block.get("headers", {})
        body = http_block.get("body", "")

        # Extract matchers
        matchers_raw = http_block.get("matchers", [])
        matchers = []
        for m in matchers_raw:
            if not isinstance(m, dict):
                continue
            matcher = {
                "type": m.get("type", "word"),
                "part": m.get("part", "body"),
            }
            if "words" in m:
                matcher["words"] = m["words"]
            if "regex" in m:
                matcher["pattern"] = m["regex"][0] if isinstance(m["regex"], list) else m["regex"]
            if "status" in m:
                matcher["values"] = m["status"]
            matchers.append(matcher)

        requests.append({
            "method": method,
            "path": paths,
            "headers": headers,
            "body": body if body else None,
            "matchers": matchers,
        })

    if not requests:
        return {}

    return {
        "id": f"NT-{tpl_id}",
        "name": name,
        "severity": SEV_MAP.get(severity.lower(), "MEDIUM"),
        "cve": cve_id,
        "cwe": cwe_id or "",
        "tags": tags + ["nuclei"],
        "source": f"nuclei:{source_file}",
        "requests": requests,
    }


def ingest(source_dir: Path, output_dir: Path, max_templates: int = 0):
    """Walk Nuclei templates repo and produce Codebuster YAML packs."""
    templates_by_category = defaultdict(list)
    total = 0
    skipped = 0

    # Categories based on directory structure
    for yf in sorted(source_dir.rglob("*.yaml")):
        try:
            data = yaml.safe_load(yf.read_text(encoding="utf-8"))
        except Exception:
            skipped += 1
            continue

        if not isinstance(data, dict) or "id" not in data:
            skipped += 1
            continue

        cb_tpl = convert_template(data, str(yf.relative_to(source_dir)))
        if not cb_tpl or not cb_tpl.get("requests"):
            skipped += 1
            continue

        # Determine category from path
        rel = yf.relative_to(source_dir)
        parts = rel.parts
        if len(parts) >= 2:
            category = parts[0]  # e.g. "cves", "misconfiguration", "exposures"
        else:
            category = "misc"

        templates_by_category[category].append(cb_tpl)
        total += 1

        if max_templates and total >= max_templates:
            break

    # Write packs
    output_dir.mkdir(parents=True, exist_ok=True)
    for category, templates in templates_by_category.items():
        safe_name = re.sub(r'[^a-z0-9_]', '_', category.lower())
        out_file = output_dir / f"{safe_name}.yaml"
        with open(out_file, "w", encoding="utf-8") as f:
            yaml.dump({"templates": templates}, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
        print(f"  {out_file.name}: {len(templates)} templates")

    print(f"\nConverted {total} templates, skipped {skipped}")


def main():
    parser = argparse.ArgumentParser(description="Ingest Nuclei templates into Codebuster YAML")
    parser.add_argument("--source", required=True, help="Path to cloned nuclei-templates repo")
    parser.add_argument("--output", default="rules/nuclei", help="Output directory")
    parser.add_argument("--max", type=int, default=0, help="Max templates (0 = all)")
    args = parser.parse_args()

    source = Path(args.source)
    if not source.exists():
        print(f"ERROR: source not found: {source}")
        sys.exit(1)

    print(f"Ingesting Nuclei templates from {source}...")
    ingest(source, Path(args.output), args.max)


if __name__ == "__main__":
    main()
