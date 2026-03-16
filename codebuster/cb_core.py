"""Core infrastructure for Codebuster: dataclasses, colors, utilities."""

import os
import sys
import re
import time
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from pathlib import Path

# Try to import colorama for Windows color support
try:
    import colorama
    colorama.init()
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False

# Try to import requests for better HTTP
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# Try to import tqdm for progress bars
try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False
    def tqdm(iterable, *args, **kwargs):
        return iterable


@dataclass
class TaintStep:
    """Represents a single step in taint propagation path."""
    file: Path
    line: int
    operation: str  # "SOURCE", "ASSIGN", "CALL", "SINK", "SANITIZE"
    description: str
    code_snippet: str


@dataclass
class Finding:
    """Security finding dataclass with all required fields."""
    id: str
    severity: str
    title: str
    module: str
    rule_id: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    file: Optional[str] = None
    url: Optional[str] = None
    line: Optional[int] = None
    col: Optional[int] = None
    snippet: Optional[str] = None
    description: str = ""
    remediation: str = ""
    confidence: str = "MEDIUM"
    cvss: Optional[float] = None
    cve: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    language: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)
    # Taint analysis fields
    taint_path: Optional[List[TaintStep]] = None
    cross_file: bool = False
    affected_files: List[Path] = field(default_factory=list)


class C:
    """ANSI color codes with Windows support."""
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RED = '\033[31m'
    ORANGE = '\033[38;5;208m'
    YELLOW = '\033[33m'
    GREEN = '\033[32m'
    CYAN = '\033[36m'
    BLUE = '\033[34m'
    PURPLE = '\033[35m'
    WHITE = '\033[37m'
    GRAY = '\033[90m'
    
    _enabled = True
    _initialized = False
    
    @classmethod
    def init(cls):
        """Initialize color support."""
        if cls._initialized:
            return
        
        cls._initialized = True
        
        # Check NO_COLOR environment variable
        if os.environ.get('NO_COLOR'):
            cls._enabled = False
            return
        
        # Check if terminal is dumb
        term = os.environ.get('TERM', '')
        if term == 'dumb':
            cls._enabled = False
            return
        
        # Windows support
        if sys.platform == 'win32':
            if HAS_COLORAMA:
                # colorama already initialized
                return
            try:
                # Try to enable ANSI on Windows 10+
                import ctypes
                kernel32 = ctypes.windll.kernel32
                # Enable virtual terminal processing
                kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            except Exception:
                cls._enabled = False
        else:
            # Unix-like systems
            if not sys.stdout.isatty():
                cls._enabled = False
    
    @classmethod
    def disable(cls):
        """Disable color output."""
        cls._enabled = False
    
    @classmethod
    def colorize(cls, text: str, color: str) -> str:
        """Apply color to text if colors are enabled."""
        cls.init()
        if not cls._enabled:
            return text
        return f"{color}{text}{cls.RESET}"


# Initialize colors
C.init()

# Severity order and colors
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SEV_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH": C.RED,
    "MEDIUM": C.YELLOW,
    "LOW": C.CYAN,
    "INFO": C.GRAY,
}

# ASCII Banner
BANNER = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ██████╗ ██████╗ ██████╗ ███████╗██████╗ ██╗   ██╗      ║
║  ██╔════╝██╔═══██╗██╔══██╗██╔════╝██╔══██╗██║   ██║      ║
║  ██║     ██║   ██║██║  ██║█████╗ ██████╔╝██║   ██║      ║
║  ██║     ██║   ██║██║  ██║██╔══╝ ██╔══██╗██║   ██║      ║
║  ╚██████╗╚██████╔╝██████╔╝███████╗██████╔╝╚██████╔╝      ║
║   ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═════╝  ╚═════╝       ║
║                                                           ║
║              Security Scanner v2.0.0                      ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
"""


def print_finding(f: Finding, idx: int, show_taint_paths: bool = False):
    """Print a finding with colored output."""
    sev_color = SEV_COLOR.get(f.severity, C.WHITE)
    sev_badge = C.colorize(f"[{f.severity}]", sev_color)
    
    print(f"\n{sev_badge} {C.BOLD}{f.title}{C.RESET} ({f.id})")
    
    # Metadata row
    meta_parts = []
    if f.module:
        meta_parts.append(f"Module: {C.CYAN}{f.module}{C.RESET}")
    if f.rule_id:
        meta_parts.append(f"Rule: {C.GRAY}{f.rule_id}{C.RESET}")
    if f.cwe:
        meta_parts.append(f"CWE: {C.YELLOW}{f.cwe}{C.RESET}")
    if f.owasp:
        meta_parts.append(f"OWASP: {C.YELLOW}{f.owasp}{C.RESET}")
    if f.cve:
        meta_parts.append(f"CVE: {C.RED}{f.cve}{C.RESET}")
    if f.cvss:
        meta_parts.append(f"CVSS: {C.RED}{f.cvss}{C.RESET}")
    if f.confidence:
        meta_parts.append(f"Confidence: {C.GRAY}{f.confidence}{C.RESET}")
    
    if meta_parts:
        print("  " + " | ".join(meta_parts))
    
    # Location
    if f.file and f.line:
        print(f"  {C.CYAN}File:{C.RESET} {f.file}:{f.line}")
    elif f.file:
        print(f"  {C.CYAN}File:{C.RESET} {f.file}")
    elif f.url:
        print(f"  {C.CYAN}URL:{C.RESET} {f.url}")
    
    # Snippet
    if f.snippet:
        snippet_lines = wrap(f.snippet, 80)
        print(f"  {C.GRAY}Snippet:{C.RESET}")
        for line in snippet_lines:
            print(f"    {C.DIM}{line}{C.RESET}")
    
    # Description
    if f.description:
        desc_lines = wrap(f.description, 80)
        print(f"  {C.BOLD}Description:{C.RESET}")
        for line in desc_lines:
            print(f"    {line}")
    
    # Remediation
    if f.remediation:
        rem_lines = wrap(f.remediation, 80)
        print(f"  {C.GREEN}Remediation:{C.RESET}")
        for line in rem_lines:
            print(f"    {C.GREEN}{line}{C.RESET}")


def print_summary(findings: List[Finding], modules_run: List[str], elapsed: float):
    """Print summary with severity bar chart."""
    print(f"\n{C.BOLD}{'='*80}{C.RESET}")
    print(f"{C.BOLD}SCAN SUMMARY{C.RESET}")
    print(f"{C.BOLD}{'='*80}{C.RESET}")
    
    # Count by severity
    counts = {sev: 0 for sev in SEV_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    
    total = len(findings)
    
    # Bar chart using block characters
    blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
    max_count = max(counts.values()) if counts.values() else 1
    
    print(f"\n{C.BOLD}Severity Distribution:{C.RESET}")
    for sev in SEV_ORDER:
        count = counts[sev]
        if max_count > 0:
            bar_length = int((count / max_count) * 20)
            try:
                bar = blocks[7] * bar_length if bar_length > 0 else ''
            except (UnicodeEncodeError, UnicodeError):
                # Fallback for Windows console encoding issues
                bar = '#' * bar_length if bar_length > 0 else ''
        else:
            bar = ''
        sev_color = SEV_COLOR.get(sev, C.WHITE)
        sev_label = C.colorize(sev.ljust(8), sev_color)
        try:
            print(f"  {sev_label} {bar} {count}")
        except UnicodeEncodeError:
            # Fallback without special characters
            print(f"  {sev:<8} {'#' * bar_length if max_count > 0 else ''} {count}")
    
    print(f"\n{C.BOLD}Total Findings:{C.RESET} {total}")
    print(f"{C.BOLD}Modules Run:{C.RESET} {', '.join(modules_run)}")
    print(f"{C.BOLD}Time Elapsed:{C.RESET} {elapsed:.2f}s")


def section(title: str, color: str = C.CYAN):
    """Print a colored section header with line."""
    print(f"\n{C.BOLD}{color}{'='*80}{C.RESET}")
    print(f"{C.BOLD}{color}{title}{C.RESET}")
    print(f"{C.BOLD}{color}{'='*80}{C.RESET}")


def wrap(text: str, width: int = 80) -> List[str]:
    """Word wrap text returning list of lines."""
    if not text:
        return []
    
    lines = []
    words = text.split()
    current_line = []
    current_length = 0
    
    for word in words:
        word_length = len(word)
        if current_length + word_length + len(current_line) <= width:
            current_line.append(word)
            current_length += word_length
        else:
            if current_line:
                lines.append(' '.join(current_line))
            current_line = [word]
            current_length = word_length
    
    if current_line:
        lines.append(' '.join(current_line))
    
    return lines


def version_in_range(version: str, spec: str) -> bool:
    """Check if version matches version spec (supports <, <=, >, >=, ==, !=)."""
    if not version or not spec:
        return False
    
    # Normalize version strings
    def normalize(v):
        # Remove leading/trailing whitespace
        v = v.strip()
        # Remove 'v' prefix if present
        if v.startswith('v'):
            v = v[1:]
        return v
    
    version = normalize(version)
    spec = spec.strip()
    
    # Parse operator and version
    operators = ['<=', '>=', '==', '!=', '<', '>']
    op = None
    spec_version = spec
    
    for operator in operators:
        if spec.startswith(operator):
            op = operator
            spec_version = normalize(spec[len(operator):])
            break
    
    if op is None:
        # Default to == if no operator
        op = '=='
        spec_version = normalize(spec)
    
    # Compare versions (simple string comparison for now)
    # For proper semver comparison, would need a library
    try:
        if op == '==':
            return version == spec_version
        elif op == '!=':
            return version != spec_version
        elif op == '<':
            return version < spec_version
        elif op == '<=':
            return version <= spec_version
        elif op == '>':
            return version > spec_version
        elif op == '>=':
            return version >= spec_version
    except Exception:
        return False
    
    return False


def disable_color():
    """Disable color output."""
    C.disable()
