"""PHP deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class PHPDeepScanner:
    """Deep scanner for PHP code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of PHP file."""
        findings = []
        
        # extract() injection
        extract_findings = self._scan_extract_injection(filepath, content)
        findings.extend(extract_findings)
        
        # /e regex modifier
        regex_findings = self._scan_regex_modifier(filepath, content)
        findings.extend(regex_findings)
        
        # Type juggling
        type_findings = self._scan_type_juggling(filepath, content)
        findings.extend(type_findings)
        
        # Object injection
        obj_findings = self._scan_object_injection(filepath, content)
        findings.extend(obj_findings)
        
        return findings
    
    def _scan_extract_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect extract() injection vulnerabilities."""
        findings = []
        
        pattern = r"extract\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"PHP-EXTRACT-{len(findings)+1:04d}",
                severity="HIGH",
                title="extract() Injection",
                module="SAST",
                rule_id="PHP-EXTRACT",
                cwe="CWE-94",
                owasp="A03:2021-Injection",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="extract() with user input enables variable injection.",
                remediation="Avoid extract() with user input. Use explicit variable assignment or array access.",
                confidence="HIGH",
                language="php",
                tags=["injection", "php"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_regex_modifier(self, filepath: Path, content: str) -> List[Finding]:
        """Detect /e regex modifier vulnerabilities."""
        findings = []
        
        pattern = r"preg_replace\s*\([^)]*\/[^/]*\/e"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"PHP-REGEX-{len(findings)+1:04d}",
                severity="CRITICAL",
                title="Regex /e Modifier Code Execution",
                module="SAST",
                rule_id="PHP-REGEX-E",
                cwe="CWE-94",
                owasp="A03:2021-Injection",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="preg_replace() with /e modifier enables code execution.",
                remediation="Remove /e modifier and use preg_replace_callback() instead.",
                confidence="HIGH",
                language="php",
                tags=["rce", "php"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_type_juggling(self, filepath: Path, content: str) -> List[Finding]:
        """Detect type juggling vulnerabilities."""
        findings = []
        
        # Pattern: == or != with user input (loose comparison)
        pattern = r"(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)\s*==|\s*==\s*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"PHP-TYPE-{len(findings)+1:04d}",
                severity="MEDIUM",
                title="Type Juggling Vulnerability",
                module="SAST",
                rule_id="PHP-TYPE-JUGGLE",
                cwe="CWE-843",
                owasp="A01:2021-Broken Access Control",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="Loose comparison (==) with user input enables type juggling attacks.",
                remediation="Use strict comparison (===) instead of loose comparison (==).",
                confidence="MEDIUM",
                language="php",
                tags=["type-juggling", "php"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_object_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect object injection vulnerabilities."""
        findings = []
        
        pattern = r"unserialize\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"PHP-OBJ-{len(findings)+1:04d}",
                    severity="CRITICAL",
                    title="Object Injection",
                    module="SAST",
                    rule_id="PHP-OBJ-INJECTION",
                    cwe="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="unserialize() with user input enables object injection and remote code execution.",
                    remediation="Avoid unserialize() with user input. Use JSON or other safe serialization formats.",
                    confidence="HIGH",
                    language="php",
                    tags=["object-injection", "rce", "php"],
                )
                findings.append(finding)
        
        return findings
