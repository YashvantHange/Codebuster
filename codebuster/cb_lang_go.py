"""Go deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
    from codebuster.cb_taint import TaintTracker
except ImportError:
    from cb_core import Finding
    from cb_taint import TaintTracker


class GoDeepScanner:
    """Deep scanner for Go code."""
    
    def __init__(self):
        self.taint_tracker = TaintTracker()
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Go file."""
        findings = []
        
        # SQL injection
        sqli_findings = self._scan_sql_injection(filepath, content)
        findings.extend(sqli_findings)
        
        # Command injection
        cmd_findings = self._scan_command_injection(filepath, content)
        findings.extend(cmd_findings)
        
        # Zip slip
        zip_findings = self._scan_zip_slip(filepath, content)
        findings.extend(zip_findings)
        
        # Race conditions
        race_findings = self._scan_race_conditions(filepath, content)
        findings.extend(race_findings)
        
        # Path traversal
        path_findings = self._scan_path_traversal(filepath, content)
        findings.extend(path_findings)
        
        return findings
    
    def _scan_sql_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect SQL injection via fmt.Sprintf."""
        findings = []
        
        # Pattern: fmt.Sprintf in SQL queries
        pattern = r"fmt\.Sprintf\s*\([^)]*SELECT|fmt\.Sprintf\s*\([^)]*INSERT|fmt\.Sprintf\s*\([^)]*UPDATE|fmt\.Sprintf\s*\([^)]*DELETE"
        
        for match in re.finditer(pattern, content, re.MULTILINE | re.IGNORECASE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for user input patterns
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(r\.FormValue|r\.PostFormValue|r\.Form|req\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"GO-SQLI-{len(findings)+1:04d}",
                    severity="CRITICAL",
                    title="SQL Injection via fmt.Sprintf",
                    module="SAST",
                    rule_id="GO-SQLI-SPRINTF",
                    cwe="CWE-89",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="fmt.Sprintf() used in SQL query with user input enables SQL injection.",
                    remediation="Use database/sql with parameterized queries (?) or sqlx with named parameters.",
                    confidence="HIGH",
                    language="go",
                    tags=["sqli", "go"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_command_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect command injection via exec.Command."""
        findings = []
        
        # Pattern: exec.Command with user input
        pattern = r"exec\.Command\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for user input
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(r\.FormValue|r\.PostFormValue|r\.Form|req\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"GO-CMD-{len(findings)+1:04d}",
                    severity="CRITICAL",
                    title="Command Injection",
                    module="SAST",
                    rule_id="GO-CMD-INJECTION",
                    cwe="CWE-78",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="exec.Command() with user input enables command injection.",
                    remediation="Validate and sanitize command arguments, or use exec.Command with separate arguments.",
                    confidence="HIGH",
                    language="go",
                    tags=["command-injection", "go"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_zip_slip(self, filepath: Path, content: str) -> List[Finding]:
        """Detect zip slip vulnerabilities."""
        findings = []
        
        # Pattern: archive extraction without path validation
        patterns = [
            r"archive/zip|archive/tar",
            r"\.ExtractTo|\.WriteTo",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                # Check for path validation
                context = content[max(0, match.start()-300):match.end()+300]
                if not re.search(r"(filepath\.Clean|filepath\.Join|strings\.HasPrefix.*\.\.)", context, re.IGNORECASE):
                    finding = Finding(
                        id=f"GO-ZIP-{len(findings)+1:04d}",
                        severity="HIGH",
                        title="Zip Slip Vulnerability",
                        module="SAST",
                        rule_id="GO-ZIP-SLIP",
                        cwe="CWE-22",
                        owasp="A01:2021-Broken Access Control",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="Archive extraction without path validation enables zip slip attack.",
                        remediation="Validate extracted file paths using filepath.Clean() and check for directory traversal sequences.",
                        confidence="MEDIUM",
                        language="go",
                        tags=["zip-slip", "go"],
                    )
                    findings.append(finding)
        
        return findings
    
    def _scan_race_conditions(self, filepath: Path, content: str) -> List[Finding]:
        """Detect concurrent map writes."""
        findings = []
        
        # Pattern: map write in goroutine without mutex
        pattern = r"go\s+func\s*\([^)]*\)\s*\{[^}]*\[.*\]\s*="
        
        for match in re.finditer(pattern, content, re.MULTILINE | re.DOTALL):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for mutex usage
            context = content[max(0, match.start()-500):match.end()+500]
            if not re.search(r"sync\.(Mutex|RWMutex)|\.Lock\(\)|\.RLock\(", context, re.IGNORECASE):
                finding = Finding(
                    id=f"GO-RACE-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Concurrent Map Write",
                    module="SAST",
                    rule_id="GO-RACE-MAP",
                    cwe="CWE-362",
                    owasp="A04:2021-Insecure Design",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Concurrent map write without mutex protection causes race condition.",
                    remediation="Use sync.Mutex or sync.RWMutex to protect map writes, or use sync.Map for concurrent access.",
                    confidence="MEDIUM",
                    language="go",
                    tags=["race-condition", "go"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_path_traversal(self, filepath: Path, content: str) -> List[Finding]:
        """Detect path traversal in file operations."""
        findings = []
        
        # Pattern: file operations with user input
        patterns = [
            r"os\.(Open|Create|OpenFile|ReadFile|WriteFile)\s*\(",
            r"ioutil\.(ReadFile|WriteFile)\s*\(",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                context = content[max(0, match.start()-200):match.end()+200]
                if re.search(r"(r\.FormValue|r\.PostFormValue|r\.Form|req\.)", context, re.IGNORECASE):
                    # Check for path validation
                    if not re.search(r"(filepath\.Clean|filepath\.Join|strings\.HasPrefix.*\.\.)", context, re.IGNORECASE):
                        finding = Finding(
                            id=f"GO-PATH-{len(findings)+1:04d}",
                            severity="HIGH",
                            title="Path Traversal",
                            module="SAST",
                            rule_id="GO-PATH-TRAVERSAL",
                            cwe="CWE-22",
                            owasp="A01:2021-Broken Access Control",
                            file=str(filepath),
                            line=line_num,
                            snippet=snippet,
                            description="File operation with user input without path validation enables path traversal.",
                            remediation="Validate file paths using filepath.Clean() and check for directory traversal sequences.",
                            confidence="HIGH",
                            language="go",
                            tags=["path-traversal", "go"],
                        )
                        findings.append(finding)
        
        return findings
