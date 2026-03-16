"""Taint analysis engine for tracking data flow from sources to sinks."""

import re
from typing import List, Dict, Set, Optional, Tuple, Any
from pathlib import Path
from dataclasses import dataclass, field

try:
    from codebuster.cb_core import Finding, TaintStep
except ImportError:
    from cb_core import Finding, TaintStep


@dataclass
class TaintSource:
    """Represents a source of untrusted data."""
    name: str
    pattern: str  # Regex pattern to identify source
    language: str  # Language this source applies to
    description: str
    severity: str = "HIGH"
    cwe: Optional[str] = None
    owasp: Optional[str] = None


@dataclass
class TaintSink:
    """Represents a dangerous operation (sink)."""
    name: str
    pattern: str  # Regex pattern to identify sink
    language: str  # Language this sink applies to
    description: str
    vulnerability_type: str  # e.g., "SQL_INJECTION", "COMMAND_INJECTION"
    severity: str = "CRITICAL"
    cwe: Optional[str] = None
    owasp: Optional[str] = None


@dataclass
class TaintVariable:
    """Represents a tainted variable."""
    name: str
    file: Path
    line: int
    source: TaintSource
    taint_type: str  # Type of taint (e.g., "USER_INPUT", "FILE_READ")


@dataclass
class TaintPropagator:
    """Handles taint propagation through code."""
    
    def __init__(self):
        # Sanitization functions that remove taint
        self.sanitizers: Dict[str, List[str]] = {
            "python": [
                r"escape\(|html\.escape\(|quote\(|urllib\.parse\.quote",
                r"re\.escape\(|json\.dumps\(|base64\.b64encode",
            ],
            "javascript": [
                r"escape\(|encodeURIComponent\(|JSON\.stringify",
            ],
            "java": [
                r"PreparedStatement|StringEscapeUtils\.escape",
            ],
        }
        
        # Propagation patterns (operations that preserve taint)
        self.propagation_patterns: Dict[str, List[str]] = {
            "python": [
                r"\+|\.format\(|f\"|f'|%",  # String operations
                r"\[.*\]|\.get\(|\.post\(|request\.",  # Dictionary/request access
            ],
            "javascript": [
                r"\+|`|\.concat\(|\.join\(",
                r"\[.*\]|\.get\(|req\.|request\.",
            ],
        }
    
    def is_sanitized(self, code: str, language: str) -> bool:
        """Check if code contains sanitization."""
        sanitizers = self.sanitizers.get(language, [])
        for pattern in sanitizers:
            if re.search(pattern, code, re.IGNORECASE):
                return True
        return False
    
    def propagates_taint(self, code: str, language: str) -> bool:
        """Check if operation propagates taint."""
        patterns = self.propagation_patterns.get(language, [])
        for pattern in patterns:
            if re.search(pattern, code, re.IGNORECASE):
                return True
        return False


class TaintTracker:
    """Main taint analysis orchestrator."""
    
    def __init__(self):
        self.sources: List[TaintSource] = []
        self.sinks: List[TaintSink] = []
        self.propagator = TaintPropagator()
        self._init_sources()
        self._init_sinks()
    
    def _init_sources(self):
        """Initialize taint sources for all languages."""
        # Python sources
        self.sources.extend([
            TaintSource(
                name="HTTP Request (Django)",
                pattern=r"request\.(GET|POST|FILES|COOKIES)\[.*\]|request\.(get|post)\(|request\.body",
                language="python",
                description="User input from HTTP request",
                cwe="CWE-20",
                owasp="A03:2021-Injection",
            ),
            TaintSource(
                name="HTTP Request (Flask)",
                pattern=r"request\.(args|form|json|files)\[.*\]|request\.(get|post)\(|flask\.request\.",
                language="python",
                description="User input from HTTP request",
                cwe="CWE-20",
                owasp="A03:2021-Injection",
            ),
            TaintSource(
                name="File Read",
                pattern=r"open\(|file\(|\.read\(|\.readline\(|\.readlines\(",
                language="python",
                description="Data read from file",
                cwe="CWE-73",
                owasp="A01:2021-Broken Access Control",
            ),
            TaintSource(
                name="Environment Variable",
                pattern=r"os\.(getenv|environ\[)|environ\.get\(",
                language="python",
                description="Environment variable",
                cwe="CWE-200",
                owasp="A05:2021-Security Misconfiguration",
            ),
            TaintSource(
                name="Database Query Result",
                pattern=r"cursor\.(fetchone|fetchall|fetchmany)\(|\.execute\(.*\)\.fetch",
                language="python",
                description="Database query result",
                cwe="CWE-89",
                owasp="A03:2021-Injection",
            ),
            # JavaScript sources
            TaintSource(
                name="HTTP Request (Express)",
                pattern=r"req\.(body|query|params|headers)\[.*\]|req\.(body|query|params|headers)\.|request\.(body|query|params)",
                language="javascript",
                description="User input from HTTP request",
                cwe="CWE-20",
                owasp="A03:2021-Injection",
            ),
            TaintSource(
                name="DOM Input",
                pattern=r"document\.(getElementById|querySelector)\(.*\)\.(value|innerHTML)|window\.location\.(search|hash)",
                language="javascript",
                description="User input from DOM",
                cwe="CWE-79",
                owasp="A03:2021-Injection",
            ),
            # Java sources
            TaintSource(
                name="HTTP Request (Spring)",
                pattern=r"@RequestParam|@PathVariable|request\.getParameter|HttpServletRequest\.get",
                language="java",
                description="User input from HTTP request",
                cwe="CWE-20",
                owasp="A03:2021-Injection",
            ),
            # Go sources
            TaintSource(
                name="HTTP Request (Go)",
                pattern=r"r\.(FormValue|PostFormValue|Form|MultipartForm)|req\.(Body|URL\.Query)",
                language="go",
                description="User input from HTTP request",
                cwe="CWE-20",
                owasp="A03:2021-Injection",
            ),
        ])
    
    def _init_sinks(self):
        """Initialize taint sinks for all languages."""
        # Python sinks
        self.sinks.extend([
            TaintSink(
                name="SQL Execution",
                pattern=r"(cursor|db|connection)\.(execute|executemany)\(|\.query\(|\.raw\(|sqlalchemy\.text\(",
                language="python",
                description="SQL query execution",
                severity="CRITICAL",
                cwe="CWE-89",
                owasp="A03:2021-Injection",
                vulnerability_type="SQL_INJECTION",
            ),
            TaintSink(
                name="Command Execution",
                pattern=r"(subprocess|os|popen)\.(call|check_call|check_output|run|Popen|system|popen)\(|eval\(|exec\(",
                language="python",
                description="Command execution",
                severity="CRITICAL",
                cwe="CWE-78",
                owasp="A03:2021-Injection",
                vulnerability_type="COMMAND_INJECTION",
            ),
            TaintSink(
                name="File Write",
                pattern=r"open\(.*['\"]w|\.write\(|\.writelines\(|shutil\.(copy|move)",
                language="python",
                description="File write operation",
                severity="HIGH",
                cwe="CWE-22",
                owasp="A01:2021-Broken Access Control",
                vulnerability_type="PATH_TRAVERSAL",
            ),
            TaintSink(
                name="Template Rendering",
                pattern=r"(render|render_template|render_string|Template\(|jinja2\.|django\.template)\(.*\)",
                language="python",
                description="Template rendering",
                severity="HIGH",
                cwe="CWE-94",
                owasp="A03:2021-Injection",
                vulnerability_type="TEMPLATE_INJECTION",
            ),
            TaintSink(
                name="HTTP Request",
                pattern=r"(requests|urllib|httplib)\.(get|post|put|delete|request|urlopen)\(|http\.client\.",
                language="python",
                description="HTTP request",
                severity="HIGH",
                cwe="CWE-918",
                owasp="A10:2021-SSRF",
                vulnerability_type="SSRF",
            ),
            # JavaScript sinks
            TaintSink(
                name="DOM Manipulation",
                pattern=r"\.(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\(|eval\(|Function\(",
                language="javascript",
                description="DOM manipulation or code execution",
                severity="CRITICAL",
                cwe="CWE-79",
                owasp="A03:2021-Injection",
                vulnerability_type="XSS",
            ),
            TaintSink(
                name="Command Execution (Node)",
                pattern=r"child_process\.(exec|execFile|spawn)\(|require\('child_process'\)",
                language="javascript",
                description="Command execution",
                severity="CRITICAL",
                cwe="CWE-78",
                owasp="A03:2021-Injection",
                vulnerability_type="COMMAND_INJECTION",
            ),
            # Java sinks
            TaintSink(
                name="SQL Execution (JDBC)",
                pattern=r"(Statement|createStatement)\.(execute|executeQuery|executeUpdate)\(|\.execute\(|PreparedStatement.*\.execute",
                language="java",
                description="SQL query execution",
                severity="CRITICAL",
                cwe="CWE-89",
                owasp="A03:2021-Injection",
                vulnerability_type="SQL_INJECTION",
            ),
            TaintSink(
                name="JNDI Lookup",
                pattern=r"InitialContext\.lookup\(|new InitialContext\(\)\.lookup",
                language="java",
                description="JNDI lookup",
                severity="CRITICAL",
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                vulnerability_type="JNDI_INJECTION",
            ),
            # Go sinks
            TaintSink(
                name="SQL Execution (Go)",
                pattern=r"\.(Query|QueryRow|Exec)\(|database/sql\.(Query|Exec)",
                language="go",
                description="SQL query execution",
                severity="CRITICAL",
                cwe="CWE-89",
                owasp="A03:2021-Injection",
                vulnerability_type="SQL_INJECTION",
            ),
        ])
    
    def find_sources(self, content: str, language: str, filepath: Path) -> List[Tuple[TaintSource, int, str]]:
        """Find all taint sources in code."""
        found_sources = []
        sources = [s for s in self.sources if s.language == language]
        
        for source in sources:
            try:
                pattern = re.compile(source.pattern, re.MULTILINE | re.IGNORECASE)
                for match in pattern.finditer(content):
                    line_num = content[:match.start()].count('\n') + 1
                    snippet = self._get_snippet(content, match.start(), match.end())
                    found_sources.append((source, line_num, snippet))
            except Exception:
                continue
        
        return found_sources
    
    def find_sinks(self, content: str, language: str, filepath: Path) -> List[Tuple[TaintSink, int, str]]:
        """Find all taint sinks in code."""
        found_sinks = []
        sinks = [s for s in self.sinks if s.language == language]
        
        for sink in sinks:
            try:
                pattern = re.compile(sink.pattern, re.MULTILINE | re.IGNORECASE)
                for match in pattern.finditer(content):
                    line_num = content[:match.start()].count('\n') + 1
                    snippet = self._get_snippet(content, match.start(), match.end())
                    found_sinks.append((sink, line_num, snippet))
            except Exception:
                continue
        
        return found_sinks
    
    def _get_snippet(self, content: str, start: int, end: int, context_lines: int = 2) -> str:
        """Extract code snippet with context."""
        lines = content.split('\n')
        start_line = content[:start].count('\n')
        end_line = content[:end].count('\n')
        
        snippet_start = max(0, start_line - context_lines)
        snippet_end = min(len(lines), end_line + context_lines + 1)
        
        return '\n'.join(lines[snippet_start:snippet_end])
    
    def track_taint_path(self, content: str, language: str, filepath: Path,
                         source_line: int, sink_line: int) -> Optional[List[TaintStep]]:
        """Track taint path from source to sink."""
        if sink_line <= source_line:
            return None
        
        path = []
        lines = content.split('\n')
        
        # Source step
        if source_line <= len(lines):
            source_snippet = self._get_snippet(content, 0, len(content))
            path.append(TaintStep(
                file=filepath,
                line=source_line,
                operation="SOURCE",
                description=f"User input source at line {source_line}",
                code_snippet=lines[source_line - 1] if source_line > 0 else ""
            ))
        
        # Check for sanitization between source and sink
        source_to_sink = '\n'.join(lines[source_line - 1:sink_line])
        if self.propagator.is_sanitized(source_to_sink, language):
            path.append(TaintStep(
                file=filepath,
                line=source_line + 1,
                operation="SANITIZE",
                description="Input sanitization detected",
                code_snippet="[Sanitization function]"
            ))
            return None  # Taint removed by sanitization
        
        # Propagation steps (simplified - would need AST for accurate tracking)
        if sink_line > source_line + 1:
            path.append(TaintStep(
                file=filepath,
                line=(source_line + sink_line) // 2,
                operation="ASSIGN",
                description=f"Taint propagated through assignment",
                code_snippet=lines[(source_line + sink_line) // 2 - 1] if (source_line + sink_line) // 2 <= len(lines) else ""
            ))
        
        # Sink step
        if sink_line <= len(lines):
            path.append(TaintStep(
                file=filepath,
                line=sink_line,
                operation="SINK",
                description=f"Dangerous sink at line {sink_line}",
                code_snippet=lines[sink_line - 1] if sink_line > 0 else ""
            ))
        
        return path if len(path) > 1 else None
    
    def analyze(self, content: str, language: str, filepath: Path) -> List[Finding]:
        """Perform taint analysis on code."""
        findings = []
        
        # Find sources and sinks
        sources = self.find_sources(content, language, filepath)
        sinks = self.find_sinks(content, language, filepath)
        
        # For each source-sink pair, check if taint can flow
        for source, source_line, source_snippet in sources:
            for sink, sink_line, sink_snippet in sinks:
                # Only check if sink is after source
                if sink_line <= source_line:
                    continue
                
                # Track taint path
                taint_path = self.track_taint_path(content, language, filepath, source_line, sink_line)
                
                if taint_path:
                    # Create finding
                    finding = Finding(
                        id=f"TAINT-{len(findings) + 1:04d}",
                        severity=sink.severity,
                        title=f"{sink.vulnerability_type.replace('_', ' ').title()} via {source.name}",
                        module="SAST",
                        rule_id=f"TAINT-{sink.vulnerability_type}",
                        cwe=sink.cwe,
                        owasp=sink.owasp,
                        file=str(filepath),
                        line=sink_line,
                        snippet=sink_snippet,
                        description=f"User input from {source.name} (line {source_line}) flows to {sink.name} (line {sink_line}) without proper sanitization.",
                        remediation=f"Sanitize input from {source.name} before using in {sink.name}. Use parameterized queries, input validation, or sanitization functions.",
                        confidence="HIGH",
                        language=language,
                        taint_path=taint_path,
                        cross_file=False,
                        affected_files=[filepath],
                        tags=[sink.vulnerability_type.lower(), "taint-analysis", language],
                        extra={
                            "source": source.name,
                            "sink": sink.name,
                            "vulnerability_type": sink.vulnerability_type,
                        }
                    )
                    findings.append(finding)
        
        return findings
