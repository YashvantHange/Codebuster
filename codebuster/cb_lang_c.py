"""C/C++ deep scanner for memory safety vulnerabilities."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class CDeepScanner:
    """Deep scanner for C/C++ code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of C/C++ file."""
        findings = []
        
        # Buffer overflow patterns
        buffer_findings = self._scan_buffer_overflow(filepath, content)
        findings.extend(buffer_findings)
        
        # Integer overflow
        int_findings = self._scan_integer_overflow(filepath, content)
        findings.extend(int_findings)
        
        # Use after free
        uaf_findings = self._scan_use_after_free(filepath, content)
        findings.extend(uaf_findings)
        
        return findings
    
    def _scan_buffer_overflow(self, filepath: Path, content: str) -> List[Finding]:
        """Detect buffer overflow vulnerabilities."""
        findings = []
        
        # gets() - always dangerous
        patterns = [
            (r"gets\s*\(", "CRITICAL", "gets() is always vulnerable to buffer overflow"),
            (r"strcpy\s*\([^,]+,\s*[^)]+\)", "CRITICAL", "strcpy() without bounds checking"),
            (r"sprintf\s*\([^,]+,\s*[^)]+\)", "HIGH", "sprintf() without bounds checking"),
            (r"scanf\s*\(\s*['\"]%s['\"]", "CRITICAL", "scanf() with %s format (unbounded)"),
            (r"strcat\s*\([^,]+,\s*[^)]+\)", "HIGH", "strcat() without bounds checking"),
        ]
        
        for pattern, severity, desc in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                finding = Finding(
                    id=f"C-BUF-{len(findings)+1:04d}",
                    severity=severity,
                    title="Buffer Overflow",
                    module="SAST",
                    rule_id="C-BUFFER-OVERFLOW",
                    cwe="CWE-120",
                    owasp="A07:2021-Identification and Authentication Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description=desc,
                    remediation="Use safe alternatives: fgets() instead of gets(), strncpy()/strlcpy() instead of strcpy(), snprintf() instead of sprintf().",
                    confidence="HIGH",
                    language="c",
                    tags=["buffer-overflow", "memory-safety", "c"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_integer_overflow(self, filepath: Path, content: str) -> List[Finding]:
        """Detect integer overflow vulnerabilities."""
        findings = []
        
        # Pattern: arithmetic operations without overflow checks
        pattern = r"(\w+)\s*[+\-*/]\s*(\w+)\s*;"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if used in memory allocation or array indexing
            context = content[max(0, match.start()-300):match.end()+300]
            if re.search(r"(malloc|calloc|realloc|\[\s*\w+\s*\])", context, re.IGNORECASE):
                finding = Finding(
                    id=f"C-INT-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Potential Integer Overflow",
                    module="SAST",
                    rule_id="C-INT-OVERFLOW",
                    cwe="CWE-190",
                    owasp="A07:2021-Identification and Authentication Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Integer arithmetic without overflow checks used in memory operations.",
                    remediation="Check for integer overflow before using in memory allocation or array indexing.",
                    confidence="MEDIUM",
                    language="c",
                    tags=["integer-overflow", "memory-safety", "c"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_use_after_free(self, filepath: Path, content: str) -> List[Finding]:
        """Detect use after free vulnerabilities."""
        findings = []
        
        # Pattern: free() followed by use of pointer
        pattern = r"free\s*\([^)]+\)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            
            # Check if pointer is used after free
            after_free = content[match.end():match.end()+500]
            ptr_match = re.search(r"free\s*\((\w+)\)", match.group(0))
            if ptr_match:
                ptr_name = ptr_match.group(1)
                if re.search(rf"\b{ptr_name}\b", after_free, re.IGNORECASE):
                    snippet = '\n'.join(lines[max(0, line_num-2):line_num+3]) if line_num <= len(lines) else ""
                    
                    finding = Finding(
                        id=f"C-UAF-{len(findings)+1:04d}",
                        severity="CRITICAL",
                        title="Use After Free",
                        module="SAST",
                        rule_id="C-UAF",
                        cwe="CWE-416",
                        owasp="A07:2021-Identification and Authentication Failures",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="Pointer used after free() enabling use-after-free vulnerability.",
                        remediation="Set pointer to NULL after free(), or use smart pointers (C++).",
                        confidence="MEDIUM",
                        language="c",
                        tags=["use-after-free", "memory-safety", "c"],
                    )
                    findings.append(finding)
        
        return findings
