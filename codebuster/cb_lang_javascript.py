"""JavaScript/TypeScript deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
    from codebuster.cb_taint import TaintTracker
except ImportError:
    from cb_core import Finding
    from cb_taint import TaintTracker


class JavaScriptDeepScanner:
    """Deep scanner for JavaScript/TypeScript code."""
    
    def __init__(self):
        self.taint_tracker = TaintTracker()
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of JavaScript/TypeScript file."""
        findings = []
        
        # Prototype pollution
        proto_findings = self._scan_prototype_pollution(filepath, content)
        findings.extend(proto_findings)
        
        # DOM XSS
        dom_findings = self._scan_dom_xss(filepath, content)
        findings.extend(dom_findings)
        
        # Node.js specific
        node_findings = self._scan_nodejs(filepath, content)
        findings.extend(node_findings)
        
        # Template injection
        template_findings = self._scan_template_injection(filepath, content)
        findings.extend(template_findings)
        
        # JSON injection
        json_findings = self._scan_json_injection(filepath, content)
        findings.extend(json_findings)
        
        # Use taint tracker
        taint_findings = self.taint_tracker.analyze(content, "javascript", filepath)
        findings.extend(taint_findings)
        
        return findings
    
    def _scan_prototype_pollution(self, filepath: Path, content: str) -> List[Finding]:
        """Detect prototype pollution vulnerabilities."""
        findings = []
        
        # Pattern: __proto__ or constructor.prototype manipulation
        patterns = [
            r"__proto__\s*[=:]",
            r"constructor\s*\.\s*prototype\s*[=:]",
            r"Object\.prototype\s*[=:]",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                finding = Finding(
                    id=f"JS-PROTO-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Prototype Pollution",
                    module="SAST",
                    rule_id="JS-PROTO-POLLUTION",
                    cwe="CWE-1321",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Prototype pollution allows modification of Object.prototype, enabling remote code execution.",
                    remediation="Avoid using __proto__ or constructor.prototype with user input. Use Object.create(null) for safe objects.",
                    confidence="HIGH",
                    language="javascript",
                    tags=["prototype-pollution", "javascript"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_dom_xss(self, filepath: Path, content: str) -> List[Finding]:
        """Detect DOM XSS vulnerabilities."""
        findings = []
        
        # Pattern: innerHTML, outerHTML, document.write with user input
        patterns = [
            r"\.innerHTML\s*=\s*[^;]+",
            r"\.outerHTML\s*=\s*[^;]+",
            r"document\.write\s*\(",
            r"eval\s*\(",
            r"Function\s*\(",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                # Check if uses request/query parameters
                context = content[max(0, match.start()-100):match.end()+100]
                if re.search(r"(req\.|request\.|query\.|params\.|location\.)", context, re.IGNORECASE):
                    finding = Finding(
                        id=f"JS-DOM-XSS-{len(findings)+1:04d}",
                        severity="CRITICAL",
                        title="DOM XSS",
                        module="SAST",
                        rule_id="JS-DOM-XSS",
                        cwe="CWE-79",
                        owasp="A03:2021-Injection",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="User input flows to DOM manipulation function enabling XSS.",
                        remediation="Use textContent instead of innerHTML, or sanitize input with DOMPurify.",
                        confidence="HIGH",
                        language="javascript",
                        tags=["xss", "dom", "javascript"],
                    )
                    findings.append(finding)
        
        return findings
    
    def _scan_nodejs(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Node.js specific vulnerabilities."""
        findings = []
        
        # Pattern: child_process.exec() with user input
        pattern = r"child_process\.(exec|execFile|spawn)\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if uses request parameters
            context = content[max(0, match.start()-100):match.end()+100]
            if re.search(r"(req\.|request\.|query\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"JS-NODE-CMD-{len(findings)+1:04d}",
                    severity="CRITICAL",
                    title="Command Injection (Node.js)",
                    module="SAST",
                    rule_id="JS-NODE-CMD",
                    cwe="CWE-78",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="User input flows to child_process enabling command injection.",
                    remediation="Use child_process.spawn() with array arguments, or validate/sanitize input.",
                    confidence="HIGH",
                    language="javascript",
                    tags=["command-injection", "nodejs", "javascript"],
                )
                findings.append(finding)
        
        # Pattern: fs.readFile() with user input
        pattern = r"fs\.(readFile|writeFile|createReadStream|createWriteStream)\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-100):match.end()+100]
            if re.search(r"(req\.|request\.|query\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"JS-NODE-FS-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Path Traversal (Node.js)",
                    module="SAST",
                    rule_id="JS-NODE-FS",
                    cwe="CWE-22",
                    owasp="A01:2021-Broken Access Control",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="User input flows to file operation enabling path traversal.",
                    remediation="Validate and sanitize file paths, use path.resolve() and path.join().",
                    confidence="HIGH",
                    language="javascript",
                    tags=["path-traversal", "nodejs", "javascript"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_template_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect template injection vulnerabilities."""
        findings = []
        
        # Pattern: EJS, Handlebars, Mustache rendering
        patterns = [
            r"ejs\.render\s*\(",
            r"handlebars\.compile\s*\(",
            r"mustache\.render\s*\(",
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                
                context = content[max(0, match.start()-100):match.end()+100]
                if re.search(r"(req\.|request\.|query\.|params\.)", context, re.IGNORECASE):
                    finding = Finding(
                        id=f"JS-TMPL-{len(findings)+1:04d}",
                        severity="HIGH",
                        title="Template Injection",
                        module="SAST",
                        rule_id="JS-TMPL-INJECTION",
                        cwe="CWE-94",
                        owasp="A03:2021-Injection",
                        file=str(filepath),
                        line=line_num,
                        snippet=snippet,
                        description="User input flows to template rendering enabling template injection.",
                        remediation="Sanitize user input before rendering templates, or use safe template rendering methods.",
                        confidence="HIGH",
                        language="javascript",
                        tags=["template-injection", "javascript"],
                    )
                    findings.append(finding)
        
        return findings
    
    def _scan_json_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect JSON injection vulnerabilities."""
        findings = []
        
        # Pattern: JSON.parse() with user input
        pattern = r"JSON\.parse\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-100):match.end()+100]
            if re.search(r"(req\.|request\.|query\.|params\.)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"JS-JSON-{len(findings)+1:04d}",
                    severity="MEDIUM",
                    title="JSON Injection",
                    module="SAST",
                    rule_id="JS-JSON-INJECTION",
                    cwe="CWE-20",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="User input flows to JSON.parse() which may enable prototype pollution or other attacks.",
                    remediation="Validate JSON structure before parsing, or use safe JSON parsers.",
                    confidence="MEDIUM",
                    language="javascript",
                    tags=["json-injection", "javascript"],
                )
                findings.append(finding)
        
        return findings
