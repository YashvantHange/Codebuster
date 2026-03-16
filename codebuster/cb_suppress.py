"""Suppression system for filtering false positives and known issues."""

import re
import fnmatch
from pathlib import Path
from typing import List, Dict, Optional, Any
from datetime import datetime

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    import json
    HAS_JSON = True
except ImportError:
    HAS_JSON = False


class SuppressionManager:
    """Manages suppression rules and applies them to findings."""
    
    def __init__(self, suppression_file: Optional[str] = None):
        """Initialize suppression manager."""
        self.suppressions: List[Dict[str, Any]] = []
        self.suppressed_count = 0
        
        if suppression_file:
            self.load_suppressions(suppression_file)
    
    def load_suppressions(self, file_path: str):
        """Load suppressions from YAML or JSON file."""
        supp_path = Path(file_path).expanduser()
        if not supp_path.exists():
            return
        
        try:
            content = supp_path.read_text(encoding='utf-8')
            
            if supp_path.suffix in ['.yaml', '.yml']:
                if not HAS_YAML:
                    return
                data = yaml.safe_load(content)
            elif supp_path.suffix == '.json':
                if not HAS_JSON:
                    return
                data = json.loads(content)
            else:
                return
            
            if isinstance(data, dict) and 'suppressions' in data:
                self.suppressions = data['suppressions']
            elif isinstance(data, list):
                self.suppressions = data
        except Exception:
            pass
    
    def is_suppressed(self, finding: Finding) -> bool:
        """Check if a finding matches any suppression rule."""
        for sup in self.suppressions:
            # Check expiration
            if sup.get('expires'):
                try:
                    expires = datetime.fromisoformat(sup['expires'].replace('Z', '+00:00'))
                    if datetime.now(expires.tzinfo) > expires:
                        continue  # Suppression expired
                except Exception:
                    pass
            
            # Rule ID match
            rule_match = True
            if sup.get('rule_id'):
                rule_match = (sup['rule_id'] == finding.rule_id)
            
            # File match
            file_match = True
            if sup.get('file'):
                file_match = (str(sup['file']) == str(finding.file))
            elif sup.get('file_pattern'):
                file_match = fnmatch.fnmatch(str(finding.file), sup['file_pattern'])
            
            # Line match (with ±5 line tolerance)
            line_match = True
            if sup.get('line') is not None:
                line_match = abs(finding.line - sup['line']) <= 5
            
            # Module match
            module_match = True
            if sup.get('module'):
                module_match = (sup['module'].lower() == finding.module.lower())
            
            # All conditions must match
            if rule_match and file_match and line_match and module_match:
                return True
        
        return False
    
    def apply_suppressions(self, findings: List[Finding]) -> List[Finding]:
        """Filter out suppressed findings."""
        self.suppressed_count = 0
        filtered = []
        
        for finding in findings:
            if not self.is_suppressed(finding):
                filtered.append(finding)
            else:
                self.suppressed_count += 1
        
        return filtered
    
    def get_suppressed_count(self) -> int:
        """Get count of suppressed findings."""
        return self.suppressed_count


class FindingFingerprint:
    """Generates unique fingerprints for findings."""
    
    @staticmethod
    def generate(finding: Finding) -> str:
        """Generate fingerprint for a finding."""
        import hashlib
        key = f"{finding.rule_id}:{finding.file}:{finding.line}"
        return hashlib.md5(key.encode()).hexdigest()[:16]


class SuppressionMatcher:
    """Matches findings against suppression patterns."""
    
    def __init__(self, suppressions: List[Dict[str, Any]]):
        """Initialize matcher with suppressions."""
        self.suppressions = suppressions
    
    def match(self, finding: Finding) -> Optional[Dict[str, Any]]:
        """Find matching suppression for a finding."""
        manager = SuppressionManager()
        manager.suppressions = self.suppressions
        if manager.is_suppressed(finding):
            # Return the matching suppression
            for sup in self.suppressions:
                rule_match = not sup.get('rule_id') or sup['rule_id'] == finding.rule_id
                file_match = True
                if sup.get('file'):
                    file_match = (str(sup['file']) == str(finding.file))
                elif sup.get('file_pattern'):
                    file_match = fnmatch.fnmatch(str(finding.file), sup['file_pattern'])
                line_match = True
                if sup.get('line') is not None:
                    line_match = abs(finding.line - sup['line']) <= 5
                if rule_match and file_match and line_match:
                    return sup
        return None


class BaselineComparator:
    """Compares findings against baseline suppressions."""
    
    def __init__(self, baseline_suppressions: List[Dict[str, Any]]):
        """Initialize with baseline suppressions."""
        self.baseline = baseline_suppressions
        self.matcher = SuppressionMatcher(baseline_suppressions)
    
    def compare(self, findings: List[Finding]) -> Dict[str, Any]:
        """Compare findings against baseline."""
        suppressed = []
        new = []
        
        for finding in findings:
            match = self.matcher.match(finding)
            if match:
                suppressed.append(finding)
            else:
                new.append(finding)
        
        return {
            'suppressed': suppressed,
            'new': new,
            'suppressed_count': len(suppressed),
            'new_count': len(new)
        }


def extract_inline_suppressions(content: str, language: str) -> List[Dict[str, Any]]:
    """Extract inline suppressions from source code."""
    suppressions = []
    
    # Pattern for inline suppressions
    pattern = r'codebuster:\s*suppress\s+([\w\-]+)\s*(.*)'
    
    # Language-specific comment patterns
    comment_patterns = {
        'python': r'#\s*' + pattern,
        'javascript': r'//\s*' + pattern,
        'typescript': r'//\s*' + pattern,
        'java': r'//\s*' + pattern,
        'c': r'//\s*' + pattern,
        'cpp': r'//\s*' + pattern,
        'csharp': r'//\s*' + pattern,
        'php': r'//\s*' + pattern,
        'ruby': r'#\s*' + pattern,
        'go': r'//\s*' + pattern,
        'rust': r'//\s*' + pattern,
    }
    
    comment_pattern = comment_patterns.get(language.lower(), r'#\s*' + pattern)
    
    for line_num, line in enumerate(content.split('\n'), 1):
        match = re.search(comment_pattern, line, re.IGNORECASE)
        if match:
            rule_id = match.group(1)
            reason = match.group(2).strip() if match.group(2) else "Inline suppression"
            suppressions.append({
                'rule_id': rule_id,
                'line': line_num,
                'reason': reason,
                'source': 'inline'
            })
    
    return suppressions
