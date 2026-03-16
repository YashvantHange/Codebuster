"""One-shot utility to export built-in SAST rules and secret patterns to YAML packs.

Usage (from project root):

    python -m tools.export_rules

This reads the current in-code SAST_RULES and SECRET_PATTERNS and writes:

    rules/sast/all.yaml
    rules/secrets/all.yaml

You can then point Codebuster at the `rules/` directory via:

    codebuster ./path --custom-rules rules
"""

from pathlib import Path

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover - helper script
    yaml = None


def export_sast_rules() -> None:
    """Export SAST_RULES to rules/sast/all.yaml."""
    try:
        from codebuster.cb_sast import SAST_RULES  # type: ignore
    except ImportError:  # fallback for running as script in repo
        from cb_sast import SAST_RULES  # type: ignore

    rules_dir = Path("rules") / "sast"
    rules_dir.mkdir(parents=True, exist_ok=True)

    out_path = rules_dir / "all.yaml"
    data = {"rules": SAST_RULES}

    if yaml is None:
        # Simple JSON-ish fallback if PyYAML not available
        import json

        out_path = out_path.with_suffix(".json")
        out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    else:
        out_path.write_text(
            yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )


def export_secret_patterns() -> None:
    """Export SECRET_PATTERNS to rules/secrets/all.yaml."""
    try:
        from codebuster.cb_secrets import SECRET_PATTERNS  # type: ignore
    except ImportError:
        from cb_secrets import SECRET_PATTERNS  # type: ignore

    rules_dir = Path("rules") / "secrets"
    rules_dir.mkdir(parents=True, exist_ok=True)

    out_path = rules_dir / "all.yaml"
    data = {"rules": SECRET_PATTERNS}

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
    export_sast_rules()
    export_secret_patterns()
    print("Exported SAST rules and secret patterns to rules/sast and rules/secrets")


if __name__ == "__main__":
    main()

