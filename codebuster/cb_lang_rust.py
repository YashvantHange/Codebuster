"""Rust deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class RustDeepScanner:
    """Deep scanner for Rust code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Rust file."""
        findings = []
        
        # unsafe blocks
        unsafe_findings = self._scan_unsafe(filepath, content)
        findings.extend(unsafe_findings)
        
        # Integer overflow
        int_findings = self._scan_integer_overflow(filepath, content)
        findings.extend(int_findings)
        
        # unwrap() usage
        unwrap_findings = self._scan_unwrap(filepath, content)
        findings.extend(unwrap_findings)
        
        return findings
    
    def _scan_unsafe(self, filepath: Path, content: str) -> List[Finding]:
        """Detect unsafe block usage."""
        findings = []
        
        pattern = r"unsafe\s*\{"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+3]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"RUST-UNSAFE-{len(findings)+1:04d}",
                severity="MEDIUM",
                title="Unsafe Block",
                module="SAST",
                rule_id="RUST-UNSAFE",
                cwe="CWE-119",
                owasp="A07:2021-Identification and Authentication Failures",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="unsafe block bypasses Rust's memory safety guarantees.",
                remediation="Review unsafe block carefully. Ensure all safety invariants are maintained.",
                confidence="LOW",
                language="rust",
                tags=["unsafe", "rust"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_integer_overflow(self, filepath: Path, content: str) -> List[Finding]:
        """Detect integer overflow vulnerabilities."""
        findings = []
        
        # Pattern: arithmetic without checked operations
        pattern = r"(\w+)\s*[+\-*/]\s*(\w+)\s*;"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if uses checked operations
            context = content[max(0, match.start()-200):match.end()+200]
            if not re.search(r"\.checked_|\.saturating_|\.wrapping_", context, re.IGNORECASE):
                finding = Finding(
                    id=f"RUST-INT-{len(findings)+1:04d}",
                    severity="LOW",
                    title="Potential Integer Overflow",
                    module="SAST",
                    rule_id="RUST-INT-OVERFLOW",
                    cwe="CWE-190",
                    owasp="A07:2021-Identification and Authentication Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Integer arithmetic without overflow checks.",
                    remediation="Use checked_add(), checked_sub(), etc., or saturating/wrapping operations.",
                    confidence="LOW",
                    language="rust",
                    tags=["integer-overflow", "rust"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_unwrap(self, filepath: Path, content: str) -> List[Finding]:
        """Detect unwrap() usage (potential panics)."""
        findings = []
        
        pattern = r"\.unwrap\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"RUST-UNWRAP-{len(findings)+1:04d}",
                severity="LOW",
                title="unwrap() Usage",
                module="SAST",
                rule_id="RUST-UNWRAP",
                cwe="CWE-754",
                owasp="A03:2021-Injection",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="unwrap() can cause panic if Option/Result is None/Err.",
                remediation="Use match, if let, or expect() with descriptive message instead of unwrap().",
                confidence="LOW",
                language="rust",
                tags=["panic", "rust"],
            )
            findings.append(finding)
        
        return findings
