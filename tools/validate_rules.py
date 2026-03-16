"""Rule validation tool — checks all YAML packs for errors.

Usage:
  python -m tools.validate_rules
  python -m tools.validate_rules --dir rules/sast
"""

import sys
import argparse
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from codebuster.cb_updater import validate_rules


def main():
    parser = argparse.ArgumentParser(description="Validate Codebuster YAML rule packs")
    parser.add_argument("--dir", type=str, default=None, help="Additional rules directory to validate")
    args = parser.parse_args()

    rules_dir = Path(args.dir) if args.dir else None
    ok = validate_rules(rules_dir)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
