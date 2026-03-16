"""Configuration system for Codebuster with YAML/JSON support."""

import os
import json
from pathlib import Path
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from codebuster import __version__
except ImportError:
    __version__ = "2.0.0"


@dataclass
class RuleConfig:
    """Rule configuration settings."""
    custom_rules_dir: Optional[str] = None
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    disabled_rules: List[str] = field(default_factory=list)


@dataclass
class ScanningConfig:
    """Scanning configuration settings."""
    max_file_size_kb: int = 300
    parallel_jobs: int = 0  # 0 = auto
    deep_analysis: bool = False


@dataclass
class DASTConfig:
    """DAST configuration settings."""
    rate_limit: int = 10  # requests per second
    user_agent: str = f"Codebuster/{__version__}"
    proxy: Optional[str] = None
    auth: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SuppressionConfig:
    """Suppression configuration settings."""
    file: Optional[str] = None
    enabled: bool = False


@dataclass
class HistoryConfig:
    """History configuration settings."""
    database: Optional[str] = None
    enabled: bool = False


@dataclass
class Config:
    """Main configuration class."""
    rules: RuleConfig = field(default_factory=RuleConfig)
    scanning: ScanningConfig = field(default_factory=ScanningConfig)
    dast: DASTConfig = field(default_factory=DASTConfig)
    suppression: SuppressionConfig = field(default_factory=SuppressionConfig)
    history: HistoryConfig = field(default_factory=HistoryConfig)


class ConfigLoader:
    """Loads and manages configuration files."""
    
    def __init__(self):
        self.config = Config()
        self.config_paths = self._get_config_paths()
    
    def _get_config_paths(self) -> List[Path]:
        """Get config file paths in precedence order."""
        paths = []
        
        # User config directory
        user_config_dir = Path.home() / ".codebuster"
        user_config_dir.mkdir(exist_ok=True)
        paths.append(user_config_dir / "config.yaml")
        paths.append(user_config_dir / "config.json")
        
        # Project config (current directory)
        project_config = Path.cwd() / ".codebuster.yaml"
        if project_config.exists():
            paths.insert(0, project_config)
        
        project_config_json = Path.cwd() / ".codebuster.json"
        if project_config_json.exists():
            paths.insert(0, project_config_json)
        
        return paths
    
    def _expand_path(self, path_str: str) -> Path:
        """Expand ~ and environment variables in path."""
        expanded = os.path.expanduser(path_str)
        expanded = os.path.expandvars(expanded)
        return Path(expanded)
    
    def load(self, config_file: Optional[str] = None) -> Config:
        """Load configuration from files."""
        # Start with defaults
        self.config = Config()
        
        # Load from config paths (in precedence order)
        config_files = []
        if config_file:
            config_files.append(Path(config_file))
        else:
            config_files = self.config_paths
        
        for config_path in config_files:
            if config_path.exists():
                try:
                    self._load_file(config_path)
                except Exception:
                    continue
        
        # Apply environment variable overrides
        self._apply_env_overrides()
        
        return self.config
    
    def _deep_merge_dict(self, base: dict, override: dict) -> dict:
        """Deep merge two dictionaries."""
        result = base.copy()
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge_dict(result[key], value)
            elif key in result and isinstance(result[key], list) and isinstance(value, list):
                # For lists, extend (config precedence means override wins)
                result[key] = value
            else:
                result[key] = value
        return result
    
    def _load_file(self, config_path: Path):
        """Load configuration from a single file."""
        content = config_path.read_text(encoding='utf-8')
        
        if config_path.suffix in ['.yaml', '.yml']:
            if not HAS_YAML:
                return
            data = yaml.safe_load(content)
        elif config_path.suffix == '.json':
            data = json.loads(content)
        else:
            return
        
        if not isinstance(data, dict):
            return
        
        # Deep merge with existing config
        config_dict = {
            'rules': {
                'custom_rules_dir': self.config.rules.custom_rules_dir,
                'severity_overrides': self.config.rules.severity_overrides.copy(),
                'disabled_rules': self.config.rules.disabled_rules.copy(),
            },
            'scanning': {
                'max_file_size_kb': self.config.scanning.max_file_size_kb,
                'parallel_jobs': self.config.scanning.parallel_jobs,
                'deep_analysis': self.config.scanning.deep_analysis,
            },
            'dast': {
                'rate_limit': self.config.dast.rate_limit,
                'user_agent': self.config.dast.user_agent,
                'proxy': self.config.dast.proxy,
                'auth': self.config.dast.auth.copy(),
            },
            'suppression': {
                'file': self.config.suppression.file,
                'enabled': self.config.suppression.enabled,
            },
            'history': {
                'database': self.config.history.database,
                'enabled': self.config.history.enabled,
            },
        }
        
        merged = self._deep_merge_dict(config_dict, data)
        
        # Apply merged config
        if 'rules' in merged:
            rules_data = merged['rules']
            if 'custom_rules_dir' in rules_data:
                self.config.rules.custom_rules_dir = rules_data['custom_rules_dir']
            if 'severity_overrides' in rules_data:
                self.config.rules.severity_overrides.update(rules_data['severity_overrides'])
            if 'disabled_rules' in rules_data:
                self.config.rules.disabled_rules = rules_data['disabled_rules']
        
        if 'scanning' in merged:
            scan_data = merged['scanning']
            if 'max_file_size_kb' in scan_data:
                self.config.scanning.max_file_size_kb = scan_data['max_file_size_kb']
            if 'parallel_jobs' in scan_data:
                self.config.scanning.parallel_jobs = scan_data['parallel_jobs']
            if 'deep_analysis' in scan_data:
                self.config.scanning.deep_analysis = scan_data['deep_analysis']
        
        if 'dast' in merged:
            dast_data = merged['dast']
            if 'rate_limit' in dast_data:
                self.config.dast.rate_limit = dast_data['rate_limit']
            if 'user_agent' in dast_data:
                self.config.dast.user_agent = dast_data['user_agent']
            if 'proxy' in dast_data:
                self.config.dast.proxy = dast_data['proxy']
            if 'auth' in dast_data:
                self.config.dast.auth.update(dast_data['auth'])
        
        if 'suppression' in merged:
            supp_data = merged['suppression']
            if 'file' in supp_data:
                self.config.suppression.file = supp_data['file']
            if 'enabled' in supp_data:
                self.config.suppression.enabled = supp_data['enabled']
        
        if 'history' in merged:
            hist_data = merged['history']
            if 'database' in hist_data:
                self.config.history.database = hist_data['database']
            if 'enabled' in hist_data:
                self.config.history.enabled = hist_data['enabled']
    
    def _apply_env_overrides(self):
        """Apply environment variable overrides."""
        # DAST proxy from environment
        if not self.config.dast.proxy:
            self.config.dast.proxy = os.environ.get('HTTP_PROXY') or os.environ.get('HTTPS_PROXY')
        
        # History database path
        if not self.config.history.database:
            hist_db = os.environ.get('CODEBUSTER_HISTORY_DB')
            if hist_db:
                self.config.history.database = hist_db
    
    def get_config(self) -> Config:
        """Get current configuration."""
        return self.config


class RuleManager:
    """Manages custom rules and rule overrides."""
    
    def __init__(self, config: Config):
        self.config = config
        self.custom_rules: List[Dict[str, Any]] = []
        self._load_custom_rules()
    
    def _load_custom_rules(self):
        """Load custom rules from directory."""
        if not self.config.rules.custom_rules_dir:
            return
        
        rules_dir = self._expand_path(self.config.rules.custom_rules_dir)
        if not rules_dir.exists() or not rules_dir.is_dir():
            return
        
        # Load YAML and JSON rule files
        for rule_file in rules_dir.glob("*.yaml"):
            self._load_rule_file(rule_file)
        for rule_file in rules_dir.glob("*.yml"):
            self._load_rule_file(rule_file)
        for rule_file in rules_dir.glob("*.json"):
            self._load_rule_file(rule_file)
    
    def _expand_path(self, path_str: str) -> Path:
        """Expand ~ and environment variables."""
        expanded = os.path.expanduser(path_str)
        expanded = os.path.expandvars(expanded)
        return Path(expanded)
    
    def _load_rule_file(self, rule_file: Path):
        """Load rules from a single file."""
        try:
            content = rule_file.read_text(encoding='utf-8')
            
            if rule_file.suffix in ['.yaml', '.yml']:
                if not HAS_YAML:
                    return
                data = yaml.safe_load(content)
            elif rule_file.suffix == '.json':
                data = json.loads(content)
            else:
                return
            
            # Support both single rule and list of rules
            if isinstance(data, dict):
                if 'rules' in data:
                    rules = data['rules']
                else:
                    rules = [data]
            elif isinstance(data, list):
                rules = data
            else:
                return
            
            for rule in rules:
                if isinstance(rule, dict):
                    self.custom_rules.append(rule)
        except Exception:
            pass
    
    def apply_severity_override(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Apply severity override to a rule."""
        rule_id = rule.get('id', '')
        if rule_id in self.config.rules.severity_overrides:
            rule = rule.copy()
            rule['sev'] = self.config.rules.severity_overrides[rule_id]
        return rule
    
    def is_rule_disabled(self, rule_id: str) -> bool:
        """Check if a rule is disabled."""
        return rule_id in self.config.rules.disabled_rules
    
    def get_custom_rules(self) -> List[Dict[str, Any]]:
        """Get all custom rules."""
        return self.custom_rules


class CustomRuleLoader:
    """Loads custom rules from directories."""
    
    @staticmethod
    def load_rules_from_dir(rules_dir: Path) -> List[Dict[str, Any]]:
        """Load all rules from a directory."""
        rules = []
        
        if not rules_dir.exists():
            return rules
        
        for rule_file in rules_dir.rglob("*.yaml"):
            rules.extend(CustomRuleLoader._load_file(rule_file))
        for rule_file in rules_dir.rglob("*.yml"):
            rules.extend(CustomRuleLoader._load_file(rule_file))
        for rule_file in rules_dir.rglob("*.json"):
            rules.extend(CustomRuleLoader._load_file(rule_file))
        
        return rules
    
    @staticmethod
    def _load_file(rule_file: Path) -> List[Dict[str, Any]]:
        """Load rules from a single file."""
        rules = []
        try:
            content = rule_file.read_text(encoding='utf-8')
            
            if rule_file.suffix in ['.yaml', '.yml']:
                if not HAS_YAML:
                    return rules
                data = yaml.safe_load(content)
            elif rule_file.suffix == '.json':
                data = json.loads(content)
            else:
                return rules
            
            if isinstance(data, dict):
                if 'rules' in data:
                    rules_data = data['rules']
                    if isinstance(rules_data, list):
                        rules = rules_data
                    else:
                        rules = [rules_data]
                else:
                    rules = [data]
            elif isinstance(data, list):
                rules = data
        except Exception:
            pass
        
        return rules
