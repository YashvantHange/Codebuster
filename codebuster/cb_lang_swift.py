"""Swift/iOS deep scanner."""

import re
from typing import List
from pathlib import Path

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


class SwiftDeepScanner:
    """Deep scanner for Swift/iOS code."""
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Swift file."""
        findings = []
        
        # Keychain security
        keychain_findings = self._scan_keychain(filepath, content)
        findings.extend(keychain_findings)
        
        # SSL pinning
        ssl_findings = self._scan_ssl_pinning(filepath, content)
        findings.extend(ssl_findings)
        
        # URLSession security
        url_findings = self._scan_urlsession(filepath, content)
        findings.extend(url_findings)
        
        return findings
    
    def _scan_keychain(self, filepath: Path, content: str) -> List[Finding]:
        """Detect Keychain security issues."""
        findings = []
        
        pattern = r"SecItemAdd|SecItemUpdate|kSecAttrAccessible"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for insecure accessibility
            context = content[max(0, match.start()-200):match.end()+200]
            if re.search(r"kSecAttrAccessibleAlways|kSecAttrAccessibleWhenUnlockedThisDeviceOnly", context, re.IGNORECASE):
                finding = Finding(
                    id=f"SWIFT-KEYCHAIN-{len(findings)+1:04d}",
                    severity="MEDIUM",
                    title="Insecure Keychain Accessibility",
                    module="SAST",
                    rule_id="SWIFT-KEYCHAIN",
                    cwe="CWE-922",
                    owasp="A02:2021-Cryptographic Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="Keychain item with insecure accessibility setting.",
                    remediation="Use kSecAttrAccessibleWhenUnlocked or kSecAttrAccessibleAfterFirstUnlock with appropriate flags.",
                    confidence="MEDIUM",
                    language="swift",
                    tags=["keychain", "ios", "swift"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_ssl_pinning(self, filepath: Path, content: str) -> List[Finding]:
        """Detect missing SSL pinning."""
        findings = []
        
        # Check for URLSession without SSL pinning
        pattern = r"URLSession\s*\([^)]*\)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            # Check for SSL pinning
            context = content[max(0, match.start()-500):match.end()+500]
            if not re.search(r"didReceiveChallenge|serverTrust|SecTrust|SSLPinning", context, re.IGNORECASE):
                finding = Finding(
                    id=f"SWIFT-SSL-{len(findings)+1:04d}",
                    severity="MEDIUM",
                    title="Missing SSL Pinning",
                    module="SAST",
                    rule_id="SWIFT-SSL-PINNING",
                    cwe="CWE-295",
                    owasp="A02:2021-Cryptographic Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="URLSession without SSL pinning enables man-in-the-middle attacks.",
                    remediation="Implement SSL pinning using URLSessionDelegate's didReceiveChallenge method.",
                    confidence="LOW",
                    language="swift",
                    tags=["ssl-pinning", "ios", "swift"],
                )
                findings.append(finding)
        
        return findings
    
    def _scan_urlsession(self, filepath: Path, content: str) -> List[Finding]:
        """Detect URLSession security issues."""
        findings = []
        
        # Check for allowInvalidCertificates or similar
        pattern = r"URLSessionConfiguration\s*\([^)]*\)"
        
        for match in re.finditer(pattern, content, re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            lines = content.split('\n')
            snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
            
            context = content[max(0, match.start()-300):match.end()+300]
            if re.search(r"allowsInvalidCertificates|allowInvalidCertificates", context, re.IGNORECASE):
                finding = Finding(
                    id=f"SWIFT-URL-{len(findings)+1:04d}",
                    severity="HIGH",
                    title="Insecure URLSession Configuration",
                    module="SAST",
                    rule_id="SWIFT-URL-INSECURE",
                    cwe="CWE-295",
                    owasp="A02:2021-Cryptographic Failures",
                    file=str(filepath),
                    line=line_num,
                    snippet=snippet,
                    description="URLSession configured to allow invalid certificates enables man-in-the-middle attacks.",
                    remediation="Remove allowsInvalidCertificates or use proper certificate validation.",
                    confidence="HIGH",
                    language="swift",
                    tags=["ssl", "ios", "swift"],
                )
                findings.append(finding)
        
        return findings
