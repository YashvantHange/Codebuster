"""Utility to split rules/sast/all.yaml into per-language SAST rule packs.

This is a maintenance helper; it does not run in normal scans.

Grouping strategy:
  - If a rule has a single language in `langs`, it goes to that language pack:
      rules/sast/python_core.yaml, javascript_core.yaml, java_core.yaml, etc.
  - If a rule has multiple languages, it goes to:
      rules/sast/multi_language.yaml
  - If `langs` is missing or empty, it goes to:
      rules/sast/generic.yaml

Existing all.yaml is left in place so nothing breaks; the loader will simply
see additional files. You can delete all.yaml later if you want only packs.

Usage (from project root):

    python -m tools.split_sast_rules
"""

from pathlib import Path
from collections import defaultdict
from typing import Dict, Any, List

try:
    import yaml  # type: ignore
except Exception:
    yaml = None


LANG_PACK_NAMES = {
    "python": "python_core",
    "javascript": "javascript_core",
    "typescript": "javascript_core",
    "java": "java_core",
    "go": "go_core",
    "php": "php_core",
    "ruby": "ruby_core",
    "c": "c_cpp_core",
    "cpp": "c_cpp_core",
    "csharp": "csharp_core",
    "rust": "rust_core",
    "kotlin": "kotlin_core",
    "swift": "swift_core",
    "shell": "shell_core",
    "yaml": "config_core",
    "terraform": "terraform_core",
}


def load_all_rules(all_path: Path) -> List[Dict[str, Any]]:
    if not all_path.exists():
        raise SystemExit(f"{all_path} not found; run tools.export_rules first.")
    if yaml is None:
        raise SystemExit("PyYAML is required to split SAST rules (pip install pyyaml).")

    data = yaml.safe_load(all_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data:
        raise SystemExit(f"{all_path} does not look like {{'rules': [...]}}")

    rules = data["rules"]
    if not isinstance(rules, list):
        raise SystemExit("Expected 'rules' to be a list.")
    return [r for r in rules if isinstance(r, dict)]


def assign_pack(rule: Dict[str, Any]) -> str:
    langs = rule.get("langs") or rule.get("languages")
    if not langs:
        return "generic"
    if not isinstance(langs, list):
        return "generic"
    if len(langs) == 1:
        lang = str(langs[0]).lower()
        return LANG_PACK_NAMES.get(lang, f"{lang}_core")
    # multiple languages
    return "multi_language"


def write_packs(base_dir: Path, packs: Dict[str, List[Dict[str, Any]]]) -> None:
    base_dir.mkdir(parents=True, exist_ok=True)
    for pack_name, rules in packs.items():
        out_path = base_dir / f"{pack_name}.yaml"
        data = {"rules": rules}
        out_path.write_text(
            yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )


def main() -> None:
    rules_root = Path("rules") / "sast"
    all_path = rules_root / "all.yaml"
    rules = load_all_rules(all_path)

    packs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rule in rules:
        pack = assign_pack(rule)
        packs[pack].append(rule)

    write_packs(rules_root, packs)
    print(f"Split {len(rules)} rules into {len(packs)} packs under {rules_root}")


if __name__ == "__main__":
    main()

