"""Ingest Gitleaks secret detection patterns into Codebuster YAML packs.

Usage:
  1. Clone https://github.com/gitleaks/gitleaks
  2. Run: python -m tools.ingest_gitleaks --source /path/to/gitleaks --output rules/secrets/

Reads the Gitleaks config file (config/gitleaks.toml or .gitleaks.toml)
and converts each [[rules]] entry into a Codebuster secret pattern.
"""

import sys
import re
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
    print("ERROR: pyyaml required. pip install pyyaml")
    sys.exit(1)

try:
    import tomllib  # Python 3.11+
except ImportError:
    try:
        import tomli as tomllib  # pip install tomli
    except ImportError:
        tomllib = None


def parse_toml_simple(content: str):
    """Very basic TOML [[rules]] parser for when tomllib is unavailable."""
    rules = []
    current = None
    for line in content.split("\n"):
        line = line.strip()
        if line == "[[rules]]":
            if current:
                rules.append(current)
            current = {}
            continue
        if current is None:
            continue
        m = re.match(r'^(\w+)\s*=\s*"(.*)"$', line)
        if m:
            current[m.group(1)] = m.group(2)
            continue
        m = re.match(r'^(\w+)\s*=\s*(\d+\.?\d*)$', line)
        if m:
            current[m.group(1)] = float(m.group(2))
            continue
        m = re.match(r"^(\w+)\s*=\s*\[(.*)\]$", line)
        if m:
            items = [s.strip().strip('"').strip("'") for s in m.group(2).split(",") if s.strip()]
            current[m.group(1)] = items
    if current:
        rules.append(current)
    return rules


def ingest(source_dir: Path, output_file: Path):
    """Convert Gitleaks config to Codebuster secret patterns."""
    # Find config file
    candidates = [
        source_dir / "config" / "gitleaks.toml",
        source_dir / ".gitleaks.toml",
        source_dir / "config.toml",
    ]
    config_file = None
    for c in candidates:
        if c.exists():
            config_file = c
            break

    if not config_file:
        print(f"ERROR: No Gitleaks config found in {source_dir}")
        print("  Looked for: config/gitleaks.toml, .gitleaks.toml, config.toml")
        sys.exit(1)

    content = config_file.read_text(encoding="utf-8")

    # Parse TOML
    if tomllib:
        try:
            data = tomllib.loads(content)
            gl_rules = data.get("rules", [])
        except Exception:
            gl_rules = parse_toml_simple(content)
    else:
        gl_rules = parse_toml_simple(content)

    # Convert to Codebuster format
    cb_patterns = []
    for gl in gl_rules:
        rule_id = gl.get("id", gl.get("description", "unknown"))
        description = gl.get("description", rule_id)
        regex_pat = gl.get("regex", gl.get("secretGroup", ""))
        keywords = gl.get("keywords", [])
        entropy = gl.get("entropy")

        if not regex_pat:
            continue

        # Validate regex
        try:
            re.compile(regex_pat)
        except re.error:
            continue

        # Build allowlist / negative pattern
        allowlist = gl.get("allowlist", {})
        neg = None
        if isinstance(allowlist, dict):
            neg_patterns = allowlist.get("regexes", [])
            if neg_patterns and isinstance(neg_patterns, list):
                neg = "|".join(neg_patterns[:3])

        cb_patterns.append({
            "id": f"GL-{rule_id}",
            "sev": "CRITICAL",
            "title": description,
            "pat": regex_pat,
            "desc": f"{description} (source: Gitleaks)",
            "neg": neg,
            "tags": ["gitleaks"] + (keywords[:5] if isinstance(keywords, list) else []),
        })

    # Write output
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as f:
        yaml.dump({"rules": cb_patterns}, f, default_flow_style=False, allow_unicode=True, sort_keys=False)

    print(f"Converted {len(cb_patterns)} Gitleaks patterns to {output_file}")


def main():
    parser = argparse.ArgumentParser(description="Ingest Gitleaks patterns into Codebuster YAML")
    parser.add_argument("--source", required=True, help="Path to cloned gitleaks repo")
    parser.add_argument("--output", default="rules/secrets/gitleaks_providers.yaml", help="Output YAML file")
    args = parser.parse_args()

    ingest(Path(args.source), Path(args.output))


if __name__ == "__main__":
    main()
