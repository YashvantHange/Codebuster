"""Export Nuclei-style templates from cb_nuclei.py into YAML packs.

Usage:

    python -m tools.export_nuclei_templates

This writes:

    rules/nuclei/all.yaml  (templates: [...])
"""

from pathlib import Path

try:
    import yaml  # type: ignore
except Exception:
    yaml = None


def export_templates() -> None:
    try:
        from codebuster.cb_nuclei import TEMPLATES  # type: ignore
    except ImportError:
        from cb_nuclei import TEMPLATES  # type: ignore

    rules_dir = Path("rules") / "nuclei"
    rules_dir.mkdir(parents=True, exist_ok=True)
    out_path = rules_dir / "all.yaml"
    data = {"templates": TEMPLATES}

    if yaml is None:
        import json

        out_path = out_path.with_suffix(".json")
        out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    else:
        out_path.write_text(
            yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )


def main() -> None:
    export_templates()
    print("Exported Nuclei templates to rules/nuclei/all.yaml")


if __name__ == "__main__":
    main()

