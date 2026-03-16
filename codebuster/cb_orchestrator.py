"""Scan Orchestrator — coordinates all scanning modules.

Separates scan logic from the CLI layer so that:
  - cli.py handles argument parsing and output only
  - ScanOrchestrator manages module selection, parallelism, dedup, timing
  - Plugins do the actual scanning
"""

import time
from pathlib import Path
from typing import List, Dict, Set, Optional, Any

try:
    from codebuster.cb_core import Finding, C, section, print_finding, print_summary
except ImportError:
    from cb_core import Finding, C, section, print_finding, print_summary

try:
    from codebuster.cb_plugins import PluginRegistry
except ImportError:
    from cb_plugins import PluginRegistry

try:
    from codebuster.cb_config import Config
except ImportError:
    from cb_config import Config


SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class ScanOrchestrator:
    """Coordinates scanning across all registered plugins."""

    def __init__(self, config: Config, registry: PluginRegistry):
        self.config = config
        self.registry = registry

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def scan(
        self,
        path_targets: List[str],
        url_targets: List[str],
        modules: List[str],
        *,
        verbosity: int = 0,
        max_size: int = 300,
        deep: bool = False,
        no_git: bool = False,
        passive: bool = False,
        max_pages: int = 50,
        script: Optional[str] = None,
        script_args: Optional[str] = None,
        rate_limiter: Any = None,
        auth_manager: Any = None,
        proxy: Optional[str] = None,
        user_agent: Optional[str] = None,
        show_taint_paths: bool = False,
    ) -> List[Finding]:
        """Run all requested modules and return a deduplicated list of findings."""

        all_findings: List[Finding] = []
        modules_run: List[str] = []
        start_time = time.time()

        # Common kwargs passed to every plugin
        common_kw = dict(
            verbosity=verbosity,
            max_size=max_size,
            deep=deep,
            no_git=no_git,
            passive=passive,
            max_pages=max_pages,
            script=script,
            script_args=script_args,
            rate_limiter=rate_limiter,
            auth_manager=auth_manager,
            proxy=proxy,
            user_agent=user_agent,
        )

        for mod_name in modules:
            plugin = self.registry.get(mod_name)
            if plugin is None:
                if verbosity >= 1:
                    print(f"{C.YELLOW}Plugin '{mod_name}' not available, skipping.{C.RESET}")
                continue

            # Decide targets
            if plugin.target_type == "path":
                targets = path_targets
            elif plugin.target_type == "url":
                targets = url_targets
            else:
                targets = path_targets + url_targets

            if not targets:
                continue

            section(f"{mod_name} Scan", C.CYAN)
            mod_start = time.time()

            try:
                findings = plugin.scan(targets, config=self.config, **common_kw)
                all_findings.extend(findings)
                modules_run.append(mod_name)
                elapsed = time.time() - mod_start
                print(f"  {C.GREEN}{mod_name} completed in {elapsed:.2f}s — "
                      f"{len(findings)} finding(s){C.RESET}\n")
            except Exception as e:
                print(f"  {C.RED}Error in {mod_name}: {e}{C.RESET}\n")

        # Post-processing
        print(f"{C.CYAN}Post-scan processing...{C.RESET}")
        before = len(all_findings)
        all_findings = self.deduplicate(all_findings)
        dupes = before - len(all_findings)
        if dupes:
            print(f"  Removed {dupes} duplicate finding(s)")

        total_elapsed = time.time() - start_time
        print(f"{C.GREEN}Scan completed in {total_elapsed:.2f}s{C.RESET}\n")

        return all_findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def deduplicate(findings: List[Finding]) -> List[Finding]:
        seen: Set = set()
        unique: List[Finding] = []
        for f in findings:
            key = (f.module, f.rule_id, f.file, f.line, f.url)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    @staticmethod
    def filter_severity(findings: List[Finding], min_severity: str) -> List[Finding]:
        threshold = SEV_ORDER.index(min_severity) if min_severity in SEV_ORDER else 3
        return [f for f in findings if SEV_ORDER.index(f.severity) <= threshold]

    @staticmethod
    def sort_by_severity(findings: List[Finding]) -> List[Finding]:
        return sorted(findings, key=lambda f: SEV_ORDER.index(f.severity)
                       if f.severity in SEV_ORDER else 99)
