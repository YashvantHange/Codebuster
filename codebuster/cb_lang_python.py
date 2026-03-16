"""Python deep scanner with AST-based taint tracking."""

import ast
import re
from typing import List, Dict, Set, Optional, Tuple, Any
from pathlib import Path

try:
    from codebuster.cb_core import Finding, TaintStep
    from codebuster.cb_taint import TaintTracker
    from codebuster.cb_project import ProjectScanner
except ImportError:
    from cb_core import Finding, TaintStep
    from cb_taint import TaintTracker
    from cb_project import ProjectScanner


class PythonDeepScanner:
    """Deep scanner for Python code using AST analysis."""
    
    def __init__(self, project_scanner: Optional[ProjectScanner] = None):
        self.taint_tracker = TaintTracker()
        self.project_scanner = project_scanner
        self.frameworks = {
            "django": False,
            "flask": False,
            "fastapi": False,
        }
    
    def detect_framework(self, content: str) -> Dict[str, bool]:
        """Detect Python web frameworks."""
        frameworks = {
            "django": bool(re.search(r"from\s+django|import\s+django|DJANGO", content, re.IGNORECASE)),
            "flask": bool(re.search(r"from\s+flask|import\s+flask|Flask\(|@app\.route", content, re.IGNORECASE)),
            "fastapi": bool(re.search(r"from\s+fastapi|import\s+fastapi|FastAPI\(|@app\.", content, re.IGNORECASE)),
        }
        self.frameworks = frameworks
        return frameworks
    
    def analyze_ast_taint(self, filepath: Path, content: str) -> List[Finding]:
        """Perform AST-based taint analysis."""
        findings = []
        
        try:
            tree = ast.parse(content)
            
            class TaintVisitor(ast.NodeVisitor):
                def __init__(self, scanner, filepath, content):
                    self.scanner = scanner
                    self.filepath = filepath
                    self.content = content
                    self.tainted_vars: Dict[str, Tuple[int, str]] = {}  # var -> (line, source)
                    self.findings = []
                
                def visit_FunctionDef(self, node):
                    # Track function parameters as potential sources
                    for arg in node.args.args:
                        # Check if function is a view/handler
                        if self._is_request_handler(node):
                            self.tainted_vars[arg.arg] = (node.lineno, "REQUEST_PARAM")
                    
                    self.generic_visit(node)
                
                def visit_Assign(self, node):
                    # Track assignments from tainted sources
                    if isinstance(node.value, ast.Call):
                        # Check for request.GET, request.POST, etc.
                        if isinstance(node.value.func, ast.Attribute):
                            if isinstance(node.value.func.value, ast.Name):
                                if node.value.func.value.id in ['request', 'req']:
                                    if node.value.func.attr in ['GET', 'POST', 'FILES', 'args', 'form', 'json']:
                                        # This is a taint source
                                        for target in node.targets:
                                            if isinstance(target, ast.Name):
                                                self.tainted_vars[target.id] = (node.lineno, "HTTP_REQUEST")
                    
                    # Check if assigned variable is tainted
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            var_name = target.id
                            # Check if value uses tainted variable
                            if self._uses_tainted(node.value):
                                self.tainted_vars[var_name] = (node.lineno, "PROPAGATED")
                    
                    self.generic_visit(node)
                
                def visit_Call(self, node):
                    # Check for dangerous sinks
                    if isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                        func_obj = node.func.value
                        
                        # SQL execution
                        if func_name in ['execute', 'executemany', 'query']:
                            if self._has_tainted_arg(node):
                                finding = self._create_sqli_finding(node, func_name)
                                if finding:
                                    self.findings.append(finding)
                        
                        # Command execution
                        if func_name in ['call', 'check_call', 'check_output', 'run', 'system', 'popen']:
                            if isinstance(func_obj, ast.Attribute) and func_obj.attr in ['subprocess', 'os']:
                                if self._has_tainted_arg(node):
                                    finding = self._create_cmd_injection_finding(node, func_name)
                                    if finding:
                                        self.findings.append(finding)
                        
                        # Template rendering
                        if func_name in ['render', 'render_template', 'render_string']:
                            if self._has_tainted_arg(node):
                                finding = self._create_template_injection_finding(node, func_name)
                                if finding:
                                    self.findings.append(finding)
                        
                        # File operations
                        if func_name in ['open', 'write', 'writelines']:
                            if self._has_tainted_arg(node):
                                finding = self._create_path_traversal_finding(node, func_name)
                                if finding:
                                    self.findings.append(finding)
                    
                    self.generic_visit(node)
                
                def _is_request_handler(self, node) -> bool:
                    """Check if function is a request handler."""
                    # Check decorators
                    for decorator in node.decorator_list:
                        if isinstance(decorator, ast.Attribute):
                            if decorator.attr in ['route', 'api_route', 'get', 'post']:
                                return True
                        elif isinstance(decorator, ast.Call):
                            if isinstance(decorator.func, ast.Attribute):
                                if decorator.func.attr in ['route', 'api_route']:
                                    return True
                    return False
                
                def _uses_tainted(self, node) -> bool:
                    """Check if AST node uses tainted variable."""
                    if isinstance(node, ast.Name):
                        return node.id in self.tainted_vars
                    elif isinstance(node, ast.BinOp):
                        return self._uses_tainted(node.left) or self._uses_tainted(node.right)
                    elif isinstance(node, ast.Call):
                        for arg in node.args:
                            if self._uses_tainted(arg):
                                return True
                    elif isinstance(node, ast.JoinedStr):  # f-string
                        for value in node.values:
                            if isinstance(value, ast.FormattedValue):
                                if self._uses_tainted(value.value):
                                    return True
                    return False
                
                def _has_tainted_arg(self, node) -> bool:
                    """Check if function call has tainted argument."""
                    for arg in node.args:
                        if self._uses_tainted(arg):
                            return True
                    return False
                
                def _create_sqli_finding(self, node, func_name) -> Optional[Finding]:
                    """Create SQL injection finding."""
                    line_num = node.lineno
                    lines = self.content.split('\n')
                    snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                    
                    return Finding(
                        id=f"PYTHON-SQLI-{len(self.findings)+1:04d}",
                        severity="CRITICAL",
                        title="SQL Injection via execute()",
                        module="SAST",
                        rule_id="PYTHON-SQLI-AST",
                        cwe="CWE-89",
                        owasp="A03:2021-Injection",
                        file=str(self.filepath),
                        line=line_num,
                        snippet=snippet,
                        description=f"User input flows to {func_name}() without parameterization, enabling SQL injection.",
                        remediation="Use parameterized queries (e.g., cursor.execute('SELECT * FROM users WHERE id = %s', [user_id])) or ORM methods.",
                        confidence="HIGH",
                        language="python",
                        tags=["sqli", "injection", "python", "ast"],
                    )
                
                def _create_cmd_injection_finding(self, node, func_name) -> Optional[Finding]:
                    """Create command injection finding."""
                    line_num = node.lineno
                    lines = self.content.split('\n')
                    snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                    
                    return Finding(
                        id=f"PYTHON-CMD-{len(self.findings)+1:04d}",
                        severity="CRITICAL",
                        title="Command Injection",
                        module="SAST",
                        rule_id="PYTHON-CMD-AST",
                        cwe="CWE-78",
                        owasp="A03:2021-Injection",
                        file=str(self.filepath),
                        line=line_num,
                        snippet=snippet,
                        description=f"User input flows to {func_name}() enabling command injection.",
                        remediation="Use subprocess without shell=True and pass arguments as a list, or validate/sanitize input.",
                        confidence="HIGH",
                        language="python",
                        tags=["command-injection", "injection", "python", "ast"],
                    )
                
                def _create_template_injection_finding(self, node, func_name) -> Optional[Finding]:
                    """Create template injection finding."""
                    line_num = node.lineno
                    lines = self.content.split('\n')
                    snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                    
                    return Finding(
                        id=f"PYTHON-TMPL-{len(self.findings)+1:04d}",
                        severity="HIGH",
                        title="Template Injection",
                        module="SAST",
                        rule_id="PYTHON-TMPL-AST",
                        cwe="CWE-94",
                        owasp="A03:2021-Injection",
                        file=str(self.filepath),
                        line=line_num,
                        snippet=snippet,
                        description=f"User input flows to {func_name}() enabling template injection.",
                        remediation="Sanitize user input before rendering templates, or use safe template rendering methods.",
                        confidence="HIGH",
                        language="python",
                        tags=["template-injection", "injection", "python", "ast"],
                    )
                
                def _create_path_traversal_finding(self, node, func_name) -> Optional[Finding]:
                    """Create path traversal finding."""
                    line_num = node.lineno
                    lines = self.content.split('\n')
                    snippet = '\n'.join(lines[max(0, line_num-2):line_num+1]) if line_num <= len(lines) else ""
                    
                    return Finding(
                        id=f"PYTHON-PATH-{len(self.findings)+1:04d}",
                        severity="HIGH",
                        title="Path Traversal",
                        module="SAST",
                        rule_id="PYTHON-PATH-AST",
                        cwe="CWE-22",
                        owasp="A01:2021-Broken Access Control",
                        file=str(self.filepath),
                        line=line_num,
                        snippet=snippet,
                        description=f"User input flows to {func_name}() enabling path traversal.",
                        remediation="Validate and sanitize file paths, use os.path.join() and os.path.abspath(), check for directory traversal sequences.",
                        confidence="HIGH",
                        language="python",
                        tags=["path-traversal", "python", "ast"],
                    )
            
            visitor = TaintVisitor(self, filepath, content)
            visitor.visit(tree)
            findings.extend(visitor.findings)
            
        except Exception:
            pass
        
        return findings
    
    def scan(self, filepath: Path, content: str) -> List[Finding]:
        """Perform deep scan of Python file."""
        findings = []
        
        # Detect framework
        self.detect_framework(content)
        
        # AST-based taint analysis
        ast_findings = self.analyze_ast_taint(filepath, content)
        findings.extend(ast_findings)
        
        # Use taint tracker for additional analysis
        taint_findings = self.taint_tracker.analyze(content, "python", filepath)
        findings.extend(taint_findings)
        
        return findings
