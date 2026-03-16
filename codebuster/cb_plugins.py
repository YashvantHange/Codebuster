"""Plugin system for Codebuster scanner modules.

Defines the ScanPlugin base class and PluginRegistry that manages
discovery, registration, and execution of scanner plugins.

Built-in plugins wrap the existing modules (SAST, Secrets, SCA, DAST, Nuclei).
External plugins can be added by placing Python files in a plugins directory
or by registering via setuptools entry points.
"""

import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Dict, Optional, Any

try:
    from codebuster.cb_core import Finding, C, section
except ImportError:
    from cb_core import Finding, C, section


# =========================================================================
# Base class
# =========================================================================

class ScanPlugin(ABC):
    """Base class for all Codebuster scanner plugins."""

    name: str = "base"
    description: str = ""
    target_type: str = "path"   # "path", "url", or "both"
    version: str = "1.0.0"

    @abstractmethod
    def scan(self, targets: List[str], config: Any = None, **kwargs) -> List[Finding]:
        """Run the scan and return findings."""

    def is_available(self) -> bool:
        """Return True if this plugin's dependencies are met."""
        return True


# =========================================================================
# Built-in plugin wrappers
# =========================================================================

class SASTPlugin(ScanPlugin):
    name = "SAST"
    description = "Static Application Security Testing"
    target_type = "path"

    def scan(self, targets, config=None, **kwargs):
        from codebuster.cb_sast import SASTScanner, collect_files
        from codebuster.cb_config import CustomRuleLoader

        custom_rules = []
        if config and config.rules.custom_rules_dir:
            rules_dir = Path(config.rules.custom_rules_dir).expanduser()
            if rules_dir.exists():
                custom_rules = CustomRuleLoader.load_rules_from_dir(rules_dir)

        scanner = SASTScanner(config=config, custom_rules=custom_rules or None)
        deep = kwargs.get("deep", False)
        max_size = kwargs.get("max_size", 300)
        verbosity = kwargs.get("verbosity", 0)
        findings = []

        for target in targets:
            files = collect_files(target, max_kb=max_size)
            for filepath, lang, content in files:
                file_findings = scanner.scan_file(filepath, lang, content, deep=deep)
                findings.extend(file_findings)
                if verbosity >= 2 and file_findings:
                    print(f"    {filepath} ({lang}) — {len(file_findings)} finding(s)")

        return findings


class SecretsPlugin(ScanPlugin):
    name = "Secrets"
    description = "Credential & Key Scanner"
    target_type = "path"

    def scan(self, targets, config=None, **kwargs):
        from codebuster.cb_secrets import SecretScanner, collect_files
        from codebuster.cb_config import CustomRuleLoader

        custom_patterns = []
        if config and config.rules.custom_rules_dir:
            rules_dir = Path(config.rules.custom_rules_dir).expanduser()
            for pf in rules_dir.glob("*secret*.yaml"):
                custom_patterns.extend(CustomRuleLoader._load_file(pf))
            for pf in rules_dir.glob("*secret*.json"):
                custom_patterns.extend(CustomRuleLoader._load_file(pf))

        scanner = SecretScanner(config=config, custom_patterns=custom_patterns or None)
        no_git = kwargs.get("no_git", False)
        max_size = kwargs.get("max_size", 500)
        verbosity = kwargs.get("verbosity", 0)
        findings = []

        for target in targets:
            files = collect_files(target, max_kb=max_size)
            for filepath, content in files:
                file_findings = scanner.scan_file(filepath, content)
                findings.extend(file_findings)
                if verbosity >= 2 and file_findings:
                    print(f"    Found {len(file_findings)} secret(s) in {filepath}")

            if not no_git:
                git_findings = scanner.scan_git_history(target)
                findings.extend(git_findings)

        return findings


class SCAPlugin(ScanPlugin):
    name = "SCA"
    description = "Software Composition Analysis"
    target_type = "path"

    def scan(self, targets, config=None, **kwargs):
        from codebuster.cb_sca import SCAScanner
        scanner = SCAScanner()
        findings = []
        for target in targets:
            findings.extend(scanner.scan_path(target))
        return findings


class DASTPlugin(ScanPlugin):
    name = "DAST"
    description = "Dynamic Application Security Testing"
    target_type = "url"

    def scan(self, targets, config=None, **kwargs):
        from codebuster.cb_dast import DASTEngine
        rate_limiter = kwargs.get("rate_limiter")
        auth_manager = kwargs.get("auth_manager")
        proxy = kwargs.get("proxy")
        user_agent = kwargs.get("user_agent")
        passive_only = kwargs.get("passive", False)
        max_pages = kwargs.get("max_pages", 50)

        engine = DASTEngine(
            rate_limiter=rate_limiter,
            auth_manager=auth_manager,
            proxy=proxy,
            user_agent=user_agent,
        )
        findings = []
        for url in targets:
            findings.extend(engine.scan(url, active=not passive_only, max_pages=max_pages))
        return findings


class NucleiPlugin(ScanPlugin):
    name = "Nuclei"
    description = "Template-Based Vulnerability Scanner"
    target_type = "url"

    def scan(self, targets, config=None, **kwargs):
        from codebuster.cb_nuclei import NucleiEngine
        script = kwargs.get("script")
        script_args = kwargs.get("script_args")
        verbosity = kwargs.get("verbosity", 0)

        engine = NucleiEngine()
        findings = []
        for url in targets:
            findings.extend(engine.scan(url, tags_filter=script_args, verbose=verbosity >= 1))
        return findings


# =========================================================================
# Plugin Registry
# =========================================================================

class PluginRegistry:
    """Discovers and manages scanner plugins."""

    def __init__(self):
        self._plugins: Dict[str, ScanPlugin] = {}
        self._disabled: set = set()
        self._register_builtins()

    def _register_builtins(self):
        """Register the built-in modules (5 core + IaC)."""
        for cls in [SASTPlugin, SecretsPlugin, SCAPlugin, DASTPlugin, NucleiPlugin]:
            plugin = cls()
            self._plugins[plugin.name] = plugin
        # Optional IaC plugin
        try:
            from codebuster.cb_iac import IaCPlugin
            iac = IaCPlugin()
            self._plugins[iac.name] = iac
        except ImportError:
            pass

    def register(self, plugin: ScanPlugin):
        """Register an external plugin."""
        self._plugins[plugin.name] = plugin

    def disable(self, name: str):
        self._disabled.add(name)

    def enable(self, name: str):
        self._disabled.discard(name)

    def get(self, name: str) -> Optional[ScanPlugin]:
        if name in self._disabled:
            return None
        return self._plugins.get(name)

    def get_plugins_for(self, target_type: str) -> List[ScanPlugin]:
        """Return active plugins that handle *target_type* ('path' or 'url')."""
        return [
            p for p in self._plugins.values()
            if p.name not in self._disabled
            and (p.target_type == target_type or p.target_type == "both")
        ]

    def get_all_active(self) -> List[ScanPlugin]:
        return [p for p in self._plugins.values() if p.name not in self._disabled]

    def list_plugins(self) -> List[Dict[str, str]]:
        """Return info about all registered plugins."""
        result = []
        for p in self._plugins.values():
            result.append({
                "name": p.name,
                "description": p.description,
                "target_type": p.target_type,
                "version": p.version,
                "enabled": p.name not in self._disabled,
                "available": p.is_available(),
            })
        return result

    def discover_plugins(self, plugin_dir: Path):
        """Discover and load plugins from a directory."""
        if not plugin_dir.exists():
            return
        import importlib.util
        for py_file in plugin_dir.glob("*.py"):
            try:
                spec = importlib.util.spec_from_file_location(py_file.stem, py_file)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    # Look for subclasses of ScanPlugin
                    for attr_name in dir(mod):
                        attr = getattr(mod, attr_name)
                        if (isinstance(attr, type) and issubclass(attr, ScanPlugin)
                                and attr is not ScanPlugin):
                            plugin = attr()
                            self.register(plugin)
            except Exception:
                continue
