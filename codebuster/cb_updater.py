"""Rule update and management system for Codebuster.

Provides:
  codebuster rules list       — show loaded packs and counts
  codebuster rules validate   — check YAML packs for errors
  codebuster rules update     — download latest packs (optional, online)
  codebuster rules update-sca — download OSV CVE database
"""

import os
import re
import json
import hashlib
from pathlib import Path
from typing import List, Dict, Any, Optional

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from codebuster.cb_core import C
except ImportError:
    from cb_core import C


# =========================================================================
# Paths
# =========================================================================

def _bundled_rules_dir() -> Path:
    """Return the rules/ directory shipped with the package."""
    return Path(__file__).resolve().parent.parent / "rules"


def _user_rules_dir() -> Path:
    """Return the user-level rules cache at ~/.codebuster/rules/."""
    d = Path.home() / ".codebuster" / "rules"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _user_data_dir() -> Path:
    d = Path.home() / ".codebuster" / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


# =========================================================================
# Rule Lister
# =========================================================================

def list_rules(rules_dir: Optional[Path] = None, verbose: bool = False):
    """Print summary of all loaded rule packs."""
    dirs = []
    bundled = _bundled_rules_dir()
    if bundled.exists():
        dirs.append(("Bundled", bundled))
    user = _user_rules_dir()
    if user.exists() and any(user.rglob("*.yaml")):
        dirs.append(("User", user))
    if rules_dir and rules_dir.exists():
        dirs.append(("Custom", rules_dir))

    total = 0
    for label, rdir in dirs:
        print(f"\n{C.BOLD}{label} rules: {rdir}{C.RESET}")
        for sub in sorted(rdir.iterdir()):
            if sub.is_dir():
                pack_total = 0
                for yf in sub.rglob("*.yaml"):
                    count = _count_rules_in_file(yf)
                    pack_total += count
                    if verbose:
                        print(f"    {yf.name}: {count} rules")
                print(f"  {C.CYAN}{sub.name}/{C.RESET}: {pack_total} rules")
                total += pack_total
            elif sub.suffix in (".yaml", ".yml", ".json"):
                count = _count_rules_in_file(sub)
                print(f"  {C.CYAN}{sub.name}{C.RESET}: {count} rules")
                total += count

    print(f"\n{C.GREEN}Total: {total} rules/patterns across all packs{C.RESET}")


def _count_rules_in_file(filepath: Path) -> int:
    """Count rules in a YAML/JSON file."""
    try:
        content = filepath.read_text(encoding="utf-8")
        if filepath.suffix in (".yaml", ".yml"):
            if not HAS_YAML:
                return 0
            data = yaml.safe_load(content)
        else:
            data = json.loads(content)

        if isinstance(data, dict):
            for key in ("rules", "templates", "passive_checks", "paths"):
                if key in data and isinstance(data[key], list):
                    return len(data[key])
            # Flat payloads file (active.yaml)
            count = 0
            for v in data.values():
                if isinstance(v, dict):
                    for vv in v.values():
                        if isinstance(vv, list):
                            count += len(vv)
            return count if count else 1
        elif isinstance(data, list):
            return len(data)
    except Exception:
        pass
    return 0


# =========================================================================
# Rule Validator
# =========================================================================

def validate_rules(rules_dir: Optional[Path] = None) -> bool:
    """Validate all YAML packs. Returns True if no errors."""
    dirs = [_bundled_rules_dir()]
    if rules_dir:
        dirs.append(rules_dir)

    errors = 0
    warnings = 0
    seen_ids: Dict[str, str] = {}  # id -> file

    for rdir in dirs:
        if not rdir.exists():
            continue
        for yf in sorted(rdir.rglob("*.yaml")):
            file_errors, file_warnings = _validate_file(yf, seen_ids)
            errors += file_errors
            warnings += file_warnings

    if errors:
        print(f"\n{C.RED}Validation FAILED: {errors} error(s), {warnings} warning(s){C.RESET}")
        return False
    else:
        print(f"\n{C.GREEN}Validation PASSED: 0 errors, {warnings} warning(s){C.RESET}")
        return True


def _validate_file(filepath: Path, seen_ids: Dict[str, str]):
    """Validate a single YAML file. Returns (errors, warnings)."""
    errors = 0
    warnings = 0

    try:
        content = filepath.read_text(encoding="utf-8")
        if not HAS_YAML:
            return 0, 0
        data = yaml.safe_load(content)
    except Exception as e:
        print(f"  {C.RED}ERROR{C.RESET} {filepath}: YAML parse error: {e}")
        return 1, 0

    if not isinstance(data, dict):
        return 0, 0

    rules = []
    for key in ("rules", "templates", "passive_checks", "paths"):
        if key in data and isinstance(data[key], list):
            rules = data[key]
            break

    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            print(f"  {C.RED}ERROR{C.RESET} {filepath}[{i}]: not a dict")
            errors += 1
            continue

        rid = rule.get("id", "")
        if not rid:
            print(f"  {C.RED}ERROR{C.RESET} {filepath}[{i}]: missing 'id'")
            errors += 1

        # Duplicate check
        if rid in seen_ids:
            print(f"  {C.YELLOW}WARN{C.RESET} {filepath}: duplicate id '{rid}' (first in {seen_ids[rid]})")
            warnings += 1
        else:
            seen_ids[rid] = str(filepath)

        # Severity check
        sev = rule.get("sev", rule.get("severity", ""))
        if sev and sev.upper() not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            print(f"  {C.RED}ERROR{C.RESET} {filepath}[{i}]: invalid severity '{sev}'")
            errors += 1

        # Pattern check (SAST/Secrets rules)
        pat = rule.get("pattern") or rule.get("pat")
        if pat:
            try:
                re.compile(pat)
            except re.error as e:
                print(f"  {C.RED}ERROR{C.RESET} {filepath}[{i}] ({rid}): invalid regex: {e}")
                errors += 1

    return errors, warnings


# =========================================================================
# Rule Updater (online, optional)
# =========================================================================

def update_rules():
    """Download latest rule packs from the update server."""
    print(f"{C.CYAN}Checking for rule updates...{C.RESET}")

    # The update URL would normally point to a release manifest.
    # For now, print instructions for manual update.
    print(f"\n{C.YELLOW}Automatic rule updates are not yet configured.{C.RESET}")
    print("To update rules manually:")
    print("  1. Download the latest rule packs from the Codebuster repository")
    print(f"  2. Place them in: {_user_rules_dir()}")
    print("  3. They will be automatically loaded on next scan")
    print()
    print("To download and convert external rules:")
    print("  python -m tools.ingest_semgrep   — Convert Semgrep rules")
    print("  python -m tools.ingest_gitleaks   — Convert Gitleaks patterns")
    print("  python -m tools.ingest_nikto      — Convert Nikto checks")
    print("  python -m tools.ingest_nuclei     — Convert Nuclei templates")


def update_sca_db():
    """Download OSV vulnerability database for offline SCA."""
    import urllib.request
    import zipfile
    import io

    ecosystems = ["PyPI", "npm", "Maven", "Go", "RubyGems", "crates.io", "Packagist"]
    base_url = "https://osv-vulnerabilities.storage.googleapis.com"
    db_dir = _user_data_dir()

    print(f"{C.CYAN}Downloading OSV vulnerability database...{C.RESET}")
    total = 0

    for eco in ecosystems:
        url = f"{base_url}/{eco}/all.zip"
        try:
            print(f"  Fetching {eco}...", end=" ", flush=True)
            req = urllib.request.Request(url, headers={"User-Agent": "Codebuster/2.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            # Extract JSON files
            eco_dir = db_dir / "osv" / eco
            eco_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                count = 0
                for name in zf.namelist():
                    if name.endswith(".json"):
                        zf.extract(name, eco_dir)
                        count += 1
                print(f"{count} advisories")
                total += count
        except Exception as e:
            print(f"FAILED ({e})")

    print(f"\n{C.GREEN}Downloaded {total} advisories across {len(ecosystems)} ecosystems{C.RESET}")
    print(f"Database stored at: {db_dir / 'osv'}")
    print("Run 'python -m tools.build_sca_db' to build the SQLite database")
