"""Java deep scanner with pattern-based analysis."""

import re
from typing import List, Optional
from pathlib import Path

try:
    from codebuster.cb_core import Finding
    from codebuster.cb_taint import TaintTracker
except ImportError:
    from cb_core import Finding
    from cb_taint import TaintTracker


class JavaDeepScanner:
    """Deep scanner for Java code."""
    
    def __init__(self):
        self.taint_tracker = TaintTracker()
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Java file."""
        findings = []
        
        # JNDI Injection detection
        jndi_findings = self._scan_jndi_injection(filepath, content)
        findings.extend(jndi_findings)
        
        # Spring Mass Assignment
        spring_findings = self._scan_spring_mass_assignment(filepath, content)
        findings.extend(spring_findings)
        
        # Struts OGNL Injection
        struts_findings = self._scan_struts_ognl(filepath, content)
        findings.extend(struts_findings)
        
        # Deserialization
        deser_findings = self._scan_deserialization(filepath, content)
        findings.extend(deser_findings)
        
        # JDBC Statement vs PreparedStatement
        jdbc_findings = self._scan_jdbc(filepath, content)
        findings.extend(jdbc_findings)
        
        # Use taint tracker
        taint_findings = self.taint_tracker.analyze(content, "java", filepath)
        findings.extend(taint_findings)
        
        return findings
    
    def _scan_jndi_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect JNDI injection vulnerabilities."""
        findings = []
        
        # Pattern: InitialContext.lookup() with user input
        pattern = r"InitialContext\s*\([^)]*\)\s*\.\s*lookup\s*\([^)]*"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if argument might be user-controlled
            arg_match = re.search(r"lookup\s*\(\s*([^)]+)", match.group(0))
            if arg_match:
                arg = arg_match.group(1)
                # Check for request parameters, user input patterns
                if re.search(r"(request|getParameter|@RequestParam|@PathVariable)", arg, re.IGNORECASE):
                    finding = Finding(
                        id=f"JAVA-JNDI-{len(findings)+1:04d}",
                        severity="CRITICAL",
                        title="JNDI Injection (Log4Shell-like)",
                        module="SAST",
                        rule_id="JAVA-JNDI",
                        cwe="CWE-502",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="JNDI lookup with user-controlled input enables remote code execution (similar to Log4Shell).",
                        remediation="Never use user input in JNDI lookups. Validate and whitelist allowed JNDI names.",
                        confidence="HIGH",
                        language="java",
                        tags=["jndi", "rce", "java", "log4shell"],
                    )
                    findings.append(finding)
        
        return findings
    
    def _scan_spring_mass_assignment(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Spring mass assignment vulnerabilities."""
        findings = []
        
        # Pattern: @ModelAttribute with sensitive fields
        pattern = r"@ModelAttribute\s+(\w+)\s+(\w+)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for sensitive field names
            field_name = match.group(2) if len(match.groups()) > 1 else ""
            sensitive_fields = ['password', 'secret', 'token', 'key', 'admin', 'role', 'permission']
            
            if any(sf in field_name.lower() for sf in sensitive_fields):
                finding = Finding(
                    id=f"JAVA-SPRING-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Spring Mass Assignment",
                    module="SAST",
                    rule_id="JAVA-SPRING-MASS",
                    cwe="CWE-915",
                    owasp="A01:2021-Broken Access Control",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description=f"@ModelAttribute allows mass assignment of sensitive field '{field_name}'.",
                    remediation="Use @JsonView, @JsonIgnore, or DTOs to prevent mass assignment of sensitive fields.",
                    confidence="MEDIUM",
                    language="java",
                    tags=["mass-assignment", "spring", "java"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_struts_ognl(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Struts OGNL injection vulnerabilities."""
        findings = []
        
        # Pattern: OGNL expression evaluation
        pattern = r"(Ognl\.(getValue|setValue)|ValueStack\.(findValue|setValue))"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"JAVA-STRUTS-{len(findings)+1:04d}",
                severity="CRITICAL",
                title="Struts OGNL Injection",
                module="SAST",
                rule_id="JAVA-STRUTS-OGNL",
                cwe="CWE-94",
                owasp="A03:2021-Injection",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="OGNL expression evaluation with user input enables remote code execution.",
                remediation="Avoid OGNL evaluation with user input. Use parameterized expressions or disable OGNL.",
                confidence="HIGH",
                language="java",
                tags=["ognl", "struts", "rce", "java"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_deserialization(self, filepath: Path, content: str) -> List[Finding]:
        """Detect insecure deserialization."""
        findings = []
        
        # Pattern: ObjectInputStream.readObject()
        pattern = r"ObjectInputStream\s*\([^)]*\)\s*\.\s*readObject\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"JAVA-DESER-{len(findings)+1:04d}",
                severity="CRITICAL",
                title="Insecure Deserialization",
                module="SAST",
                rule_id="JAVA-DESER",
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="ObjectInputStream.readObject() with untrusted data enables remote code execution.",
                remediation="Avoid deserializing untrusted data. Use JSON or XML parsers, or implement custom deserialization with validation.",
                confidence="HIGH",
                language="java",
                tags=["deserialization", "rce", "java"],
            )
            findings.append(finding)
        
        return findings
    
    def _scan_jdbc(self, filepath: Path, content: str) -> List[Finding]:
        """Detect JDBC Statement vs PreparedStatement usage."""
        findings = []
        
        # Pattern: Statement.execute() with string concatenation
        pattern = r"Statement\s*\.\s*(execute|executeQuery|executeUpdate)\s*\([^)]*\+"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            finding = Finding(
                id=f"JAVA-JDBC-{len(findings)+1:04d}",
                severity="CRITICAL",
                title="SQL Injection via Statement",
                module="SAST",
                rule_id="JAVA-JDBC-STATEMENT",
                cwe="CWE-89",
                owasp="A03:2021-Injection",
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description="Statement.execute() with string concatenation enables SQL injection. Use PreparedStatement instead.",
                remediation="Replace Statement with PreparedStatement and use parameterized queries.",
                confidence="HIGH",
                language="java",
                tags=["sqli", "jdbc", "java"],
            )
            findings.append(finding)
        
        return findings
