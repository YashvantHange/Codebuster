"""Ruby deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class RubyDeepScanner:
    """Deep scanner for Ruby code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Ruby file."""
        findings = []
        
        # constantize() injection
        const_findings = self._scan_constantize(filepath, content)
        findings.extend(const_findings)
        
        # Marshal.load() deserialization
        marshal_findings = self._scan_marshal(filepath, content)
        findings.extend(marshal_findings)
        
        # send() method calls
        send_findings = self._scan_send(filepath, content)
        findings.extend(send_findings)
        
        return findings
    
    def _scan_constantize(self, filepath: Path, content: str) -> List[Finding]:
        """Detect constantize() injection vulnerabilities."""
        findings = []
        
        pattern = r"\.constantize\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(params\[|request\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"RUBY-CONST-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="constantize() Injection",
                    module="SAST",
                    rule_id="RUBY-CONSTANTIZE",
                    cwe="CWE-94",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="constantize() with user input enables class name injection.",
                    remediation="Avoid constantize() with user input. Use whitelist of allowed class names.",
                    confidence="HIGH",
                    language="ruby",
                    tags=["injection", "ruby"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_marshal(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Marshal.load() deserialization vulnerabilities."""
        findings = []
        
        pattern = r"Marshal\.load\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(params\[|request\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"RUBY-MARSHAL-{len(findings)+1:04d}",
                    severity="CRITICAL",
                    title="Marshal.load() Deserialization",
                    module="SAST",
                    rule_id="RUBY-MARSHAL",
                    cwe="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Marshal.load() with user input enables remote code execution.",
                    remediation="Avoid Marshal.load() with user input. Use JSON or other safe serialization formats.",
                    confidence="HIGH",
                    language="ruby",
                    tags=["deserialization", "rce", "ruby"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_send(self, filepath: Path, content: str) -> List[Finding]:
        """Detect send() method call vulnerabilities."""
        findings = []
        
        pattern = r"\.send\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(params\[|request\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"RUBY-SEND-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="send() Method Injection",
                    module="SAST",
                    rule_id="RUBY-SEND",
                    cwe="CWE-94",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="send() with user input enables method name injection.",
                    remediation="Avoid send() with user input. Use whitelist of allowed method names.",
                    confidence="HIGH",
                    language="ruby",
                    tags=["injection", "ruby"],
                )
                findings.append(finding)
        
        return findings
