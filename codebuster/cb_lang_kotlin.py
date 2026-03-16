"""Kotlin/Android deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class KotlinDeepScanner:
    """Deep scanner for Kotlin/Android code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Kotlin file."""
        findings = []
        
        # Android WebView XSS
        webview_findings = self._scan_webview_xss(filepath, content)
        findings.extend(webview_findings)
        
        # Intent injection
        intent_findings = self._scan_intent_injection(filepath, content)
        findings.extend(intent_findings)
        
        # SharedPreferences security
        prefs_findings = self._scan_shared_prefs(filepath, content)
        findings.extend(prefs_findings)
        
        return findings
    
    def _scan_webview_xss(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Android WebView XSS vulnerabilities."""
        findings = []
        
        pattern = r"webView\.(loadUrl|loadData|evaluateJavascript)\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(intent\.|getStringExtra|getExtras)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"KOTLIN-WEBVIEW-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="WebView XSS",
                    module="SAST",
                    rule_id="KOTLIN-WEBVIEW-XSS",
                    cwe="CWE-79",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="WebView loading content from Intent enables XSS.",
                    remediation="Validate and sanitize content before loading in WebView, or use loadDataWithBaseURL().",
                    confidence="HIGH",
                    language="kotlin",
                    tags=["xss", "webview", "android", "kotlin"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_intent_injection(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Intent injection vulnerabilities."""
        findings = []
        
        pattern = r"Intent\s*\([^)]*\)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"(getStringExtra|getExtras|getIntent)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"KOTLIN-INTENT-{len(findings)+1:04d}",
                    severity="MEDIUM",
                    title="Intent Injection",
                    module="SAST",
                    rule_id="KOTLIN-INTENT-INJECTION",
                    cwe="CWE-20",
                    owasp="A03:2021-Injection",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Intent created from untrusted input enables component hijacking.",
                    remediation="Validate Intent components and extras before use.",
                    confidence="MEDIUM",
                    language="kotlin",
                    tags=["intent-injection", "android", "kotlin"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_shared_prefs(self, filepath: Path, content: str) -> List[Finding]:
        """Detect SharedPreferences security issues."""
        findings = []
        
        pattern = r"getSharedPreferences\s*\("
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check if MODE_WORLD_READABLE or MODE_WORLD_WRITABLE
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"MODE_WORLD_(READABLE|WRITABLE)", context, re.IGNORECASE):
                finding = Finding(
                    id=f"KOTLIN-PREFS-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Insecure SharedPreferences",
                    module="SAST",
                    rule_id="KOTLIN-PREFS-MODE",
                    cwe="CWE-276",
                    owasp="A01:2021-Broken Access Control",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="SharedPreferences with MODE_WORLD_READABLE/WRITABLE exposes data to other apps.",
                    remediation="Use MODE_PRIVATE for SharedPreferences, or use EncryptedSharedPreferences.",
                    confidence="HIGH",
                    language="kotlin",
                    tags=["sharedpreferences", "android", "kotlin"],
                )
                findings.append(finding)
        
        return findings
