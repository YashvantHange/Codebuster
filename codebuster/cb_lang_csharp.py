"""C# deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class CSharpDeepScanner:
    """Deep scanner for C# code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of C# file."""
        findings = []
        
        # BinaryFormatter deserialization
        binary_findings = self._scan_binary_formatter(filepath, content)
        findings.extend(binary_findings)
        
        # Entity Framework raw SQL
        ef_findings = self._scan_ef_raw_sql(filepath, content)
        findings.extend(ef_findings)
        
        # ViewState deserialization
        viewstate_findings = self._scan_viewstate(filepath, content)
        findings.extend(viewstate_findings)
        
        return findings
    
    def _scan_binary_formatter(self, filepath: Path, content: str) -> List[Finding]:
        """Detect BinaryFormatter deserialization vulnerabilities."""
        findings = []
        
        pattern = r"BinaryFormatter\s*\([^)]*\)\s*\.\s*Deserialize\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"CSHARP-BINARY-{len(findings)+1:04d}",
                severity="CRITICAL",
                title="BinaryFormatter Deserialization",
                module="SAST",
                rule_id="CSHARP-BINARY-FORMATTER",
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="BinaryFormatter.Deserialize() enables remote code execution.",
                remediation="Avoid BinaryFormatter. Use JsonSerializer, XmlSerializer, or DataContractSerializer instead.",
                confidence="HIGH",
                language="csharp",
                tags=["deserialization", "rce", "csharp"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_ef_raw_sql(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Entity Framework raw SQL injection."""
        findings = []
        
        patterns = [
            r"\.SqlQuery\s*\(",
            r"\.ExecuteSqlCommand\s*\(",
            r"\.FromSqlRaw\s*\(",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                context = content[max(0, match.start()-200):match.end()+200]
                if re.search(r"\+|string\.Format|$\{", context, re.IGNORECASE):
                    finding = Finding(
                        id=f"CSHARP-EF-{len(findings)+1:04d}",
                        severity="CRITICAL",
                        title="Entity Framework Raw SQL Injection",
                        module="SAST",
                        rule_id="CSHARP-EF-RAW-SQL",
                        cwe="CWE-89",
                        owasp="A03:2021-Injection",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="Entity Framework raw SQL with string concatenation enables SQL injection.",
                        remediation="Use parameterized queries or LINQ instead of raw SQL with string concatenation.",
                        confidence="HIGH",
                        language="csharp",
                        tags=["sqli", "ef", "csharp"],
                    )
                    findings.append(finding)
        
        return findings
    
    def _scan_viewstate(self, filepath: Path, content: str) -> List[Finding]:
        """Detect ViewState deserialization vulnerabilities."""
        findings = []
        
        pattern = r"ViewState\s*\[|Page\.ViewState"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if ViewState is not encrypted
            context = content[max(0, match.start()-500):match.end()+500]
            if not re.search(r"ViewStateEncryptionMode|EnableViewStateMac", context, re.IGNORECASE):
                finding = Finding(
                    id=f"CSHARP-VS-{len(findings)+1:04d}",
                    severity="MEDIUM",
                    title="Insecure ViewState",
                    module="SAST",
                    rule_id="CSHARP-VIEWSTATE",
                    cwe="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="ViewState without encryption or MAC enables tampering and deserialization attacks.",
                    remediation="Enable ViewStateEncryptionMode and EnableViewStateMac in web.config.",
                    confidence="MEDIUM",
                    language="csharp",
                    tags=["viewstate", "csharp"],
                )
                findings.append(finding)
        
        return findings
