"""Ingest Semgrep rules into Codebuster YAML packs.

Usage:
  1. Clone or download https://github.com/semgrep/semgrep-rules
  2. Run: python -m tools.ingest_semgrep --source /path/to/semgrep-rules --output rules/sast/

This script walks all *.yaml files in the Semgrep rules repo, extracts
rules that use pattern-regex or simple pattern fields, and converts them
into Codebuster DSL YAML packs organized by language.
"""

import sys
import re
import json
import argparse
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
    print("ERROR: pyyaml is required. Install with: pip install pyyaml")
    sys.exit(1)


# Semgrep severity -> Codebuster severity
SEV_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

# Semgrep language names -> Codebuster language names
LANG_MAP = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "java": "java",
    "go": "go",
    "ruby": "ruby",
    "php": "php",
    "csharp": "csharp",
    "c": "c",
    "cpp": "cpp",
    "rust": "rust",
    "kotlin": "kotlin",
    "swift": "swift",
    "scala": "java",    # close enough
    "bash": "shell",
    "sh": "shell",
    "yaml": "yaml",
    "json": "json",
    "terraform": "terraform",
    "hcl": "terraform",
    "generic": "_any",
}


def extract_regex_from_pattern(pattern_str: str) -> str:
    """Best-effort conversion of Semgrep pattern to regex.

    Semgrep patterns use $VAR for metavariables and ... for ellipsis.
    We convert those to regex wildcards.
    """
    if not pattern_str:
        return ""
    # Replace Semgrep metavariables with regex wildcards
    result = pattern_str
    result = re.sub(r'\$[A-Z_]+', r'\\w+', result)
    result = result.replace("...", ".*?")
    # Escape regex special chars that are literal in Semgrep
    for ch in r"()[]{}|+?^":
        result = result.replace(ch, "\\" + ch)
    return result


def convert_rule(semgrep_rule: dict, source_file: str) -> dict:
    """Convert a single Semgrep rule to Codebuster DSL."""
    rule_id = semgrep_rule.get("id", "unknown")
    message = semgrep_rule.get("message", "")
    severity = semgrep_rule.get("severity", "WARNING")
    languages = semgrep_rule.get("languages", [])
    metadata = semgrep_rule.get("metadata", {})

    # Extract pattern
    pattern = ""
    engine = "regex"

    if "pattern-regex" in semgrep_rule:
        pattern = semgrep_rule["pattern-regex"]
        engine = "regex"
    elif "pattern" in semgrep_rule:
        pat = semgrep_rule["pattern"]
        if isinstance(pat, str):
            pattern = extract_regex_from_pattern(pat)
            engine = "regex"
    elif "patterns" in semgrep_rule:
        # Multi-pattern rule — try to extract the first regex-convertible pattern
        for p in semgrep_rule["patterns"]:
            if isinstance(p, dict):
                if "pattern-regex" in p:
                    pattern = p["pattern-regex"]
                    engine = "regex"
                    break
                elif "pattern" in p:
                    pattern = extract_regex_from_pattern(p["pattern"])
                    engine = "regex"
                    break

    if not pattern:
        return {}

    # Map languages
    cb_langs = []
    for lang in languages:
        mapped = LANG_MAP.get(lang.lower())
        if mapped:
            cb_langs.append(mapped)

    if not cb_langs:
        cb_langs = ["_any"]

    # Extract metadata
    cwe_list = metadata.get("cwe", [])
    if isinstance(cwe_list, str):
        cwe_list = [cwe_list]
    cwe = cwe_list[0] if cwe_list else ""

    owasp_list = metadata.get("owasp", [])
    if isinstance(owasp_list, str):
        owasp_list = [owasp_list]
    owasp = owasp_list[0] if owasp_list else ""

    references = metadata.get("references", [])
    if isinstance(references, str):
        references = [references]

    return {
        "id": f"SG-{rule_id}",
        "title": message[:120] if message else rule_id,
        "sev": SEV_MAP.get(severity.upper(), "MEDIUM"),
        "cwe": cwe,
        "owasp": owasp,
        "desc": message,
        "fix": metadata.get("fix", "Review and fix the detected issue."),
        "langs": cb_langs,
        "engine": engine,
        "pattern": pattern,
        "tags": metadata.get("tags", []) + ["semgrep"],
        "source": f"semgrep:{source_file}",
        "references": references[:3],
    }


def ingest(source_dir: Path, output_dir: Path, max_rules: int = 0):
    """Walk Semgrep rules repo and produce Codebuster YAML packs."""
    rules_by_lang = defaultdict(list)
    total = 0
    skipped = 0

    for yf in sorted(source_dir.rglob("*.yaml")):
        try:
            data = yaml.safe_load(yf.read_text(encoding="utf-8"))
        except Exception:
            continue

        if not isinstance(data, dict) or "rules" not in data:
            continue

        for sr in data["rules"]:
            if not isinstance(sr, dict):
                continue
            cb_rule = convert_rule(sr, str(yf.relative_to(source_dir)))
            if not cb_rule or not cb_rule.get("pattern"):
                skipped += 1
                continue

            # Validate regex compiles
            try:
                re.compile(cb_rule["pattern"])
            except re.error:
                skipped += 1
                continue

            primary_lang = cb_rule["langs"][0] if cb_rule["langs"] else "_any"
            rules_by_lang[primary_lang].append(cb_rule)
            total += 1

            if max_rules and total >= max_rules:
                break
        if max_rules and total >= max_rules:
            break

    # Write packs
    output_dir.mkdir(parents=True, exist_ok=True)
    for lang, rules in rules_by_lang.items():
        out_file = output_dir / f"{lang}_semgrep.yaml"
        with open(out_file, "w", encoding="utf-8") as f:
            yaml.dump({"rules": rules}, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
        print(f"  {out_file.name}: {len(rules)} rules")

    print(f"\nConverted {total} rules, skipped {skipped}")


def main():
    parser = argparse.ArgumentParser(description="Ingest Semgrep rules into Codebuster YAML packs")
    parser.add_argument("--source", required=True, help="Path to cloned semgrep-rules repo")
    parser.add_argument("--output", default="rules/sast", help="Output directory for YAML packs")
    parser.add_argument("--max", type=int, default=0, help="Max rules to convert (0 = all)")
    args = parser.parse_args()

    source = Path(args.source)
    if not source.exists():
        print(f"ERROR: source directory not found: {source}")
        sys.exit(1)

    print(f"Ingesting Semgrep rules from {source}...")
    ingest(source, Path(args.output), args.max)


if __name__ == "__main__":
    main()
