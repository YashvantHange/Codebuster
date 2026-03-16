"""Multi-file analysis infrastructure for project-wide vulnerability detection."""

import ast
import re
from typing import List, Dict, Set, Optional, Tuple, Any
from pathlib import Path
from collections import defaultdict, deque

try:
    from codebuster.cb_core import Finding, TaintStep
    from codebuster.cb_taint import TaintTracker
    from codebuster.cb_lang import detect_language, SUPPORTED_EXTENSIONS
except ImportError:
    from cb_core import Finding, TaintStep
    from cb_taint import TaintTracker
    from cb_lang import detect_language, SUPPORTED_EXTENSIONS


class ImportResolver:
    """Resolves imports across files for cross-file analysis."""
    
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.import_cache: Dict[str, Optional[Path]] = {}
    
    def resolve_python_import(self, import_stmt: str, from_file: Path) -> Optional[Path]:
        """Resolve Python import to file path."""
        # Handle: from module import name
        # Handle: import module
        # Handle: from module.submodule import name
        
        # Remove 'from' and 'import' keywords
        parts = import_stmt.replace('from', '').replace('import', '').strip().split()
        if not parts:
            return None
        
        module_path = parts[0]
        
        # Convert dots to path separators
        module_parts = module_path.split('.')
        
        # Try relative import first
        from_dir = from_file.parent
        for part in module_parts:
            potential_file = from_dir / f"{part}.py"
            if potential_file.exists():
                return potential_file
            potential_dir = from_dir / part
            if potential_dir.exists() and (potential_dir / "__init__.py").exists():
                from_dir = potential_dir
                continue
        
        # Try absolute import from project root
        from_dir = self.project_root
        for part in module_parts:
            potential_file = from_dir / f"{part}.py"
            if potential_file.exists():
                return potential_file
            potential_dir = from_dir / part
            if potential_dir.exists():
                if (potential_dir / "__init__.py").exists():
                    from_dir = potential_dir
                else:
                    return None
            else:
                return None
        
        # Check if we ended up at a directory with __init__.py
        if from_dir.exists() and (from_dir / "__init__.py").exists():
            return from_dir / "__init__.py"
        
        return None
    
    def resolve_javascript_import(self, import_stmt: str, from_file: Path) -> Optional[Path]:
        """Resolve JavaScript/TypeScript import to file path."""
        # Handle: import x from 'path'
        # Handle: import { x } from 'path'
        # Handle: require('path')
        
        # Extract path from quotes
        match = re.search(r"['\"]([^'\"]+)['\"]", import_stmt)
        if not match:
            return None
        
        import_path = match.group(1)
        
        # Handle relative imports
        if import_path.startswith('.'):
            from_dir = from_file.parent
            if import_path.startswith('./'):
                import_path = import_path[2:]
            elif import_path.startswith('../'):
                # Go up directories
                parts = import_path.split('../')
                for _ in parts[:-1]:
                    from_dir = from_dir.parent
                import_path = parts[-1]
            
            # Try .js, .jsx, .ts, .tsx extensions
            for ext in ['.js', '.jsx', '.ts', '.tsx', '']:
                potential_file = from_dir / f"{import_path}{ext}"
                if potential_file.exists():
                    return potential_file
                potential_dir = from_dir / import_path
                if potential_dir.exists() and (potential_dir / "index.js").exists():
                    return potential_dir / "index.js"
        
        # Handle node_modules (skip for now)
        if 'node_modules' in import_path:
            return None
        
        return None
    
    def resolve_java_import(self, import_stmt: str, from_file: Path) -> Optional[Path]:
        """Resolve Java import to file path."""
        # Handle: import com.example.Class;
        # Handle: import com.example.*;
        
        match = re.search(r"import\s+([\w.]+)", import_stmt)
        if not match:
            return None
        
        package_path = match.group(1)
        if package_path.endswith('*'):
            package_path = package_path[:-1]
        
        # Convert dots to path separators
        path_parts = package_path.split('.')
        
        # Find source root (src/main/java or src)
        from_dir = from_file.parent
        while from_dir != self.project_root.parent:
            if (from_dir / "src").exists():
                src_dir = from_dir / "src" / "main" / "java"
                if not src_dir.exists():
                    src_dir = from_dir / "src"
                
                # Build path
                potential_file = src_dir
                for part in path_parts:
                    potential_file = potential_file / part
                potential_file = potential_file.with_suffix('.java')
                
                if potential_file.exists():
                    return potential_file
            from_dir = from_dir.parent
        
        return None
    
    def resolve_go_import(self, import_stmt: str, from_file: Path) -> Optional[Path]:
        """Resolve Go import to file path."""
        # Handle: import "github.com/user/repo/package"
        # Handle: import "local/package"
        
        match = re.search(r'import\s+"([^"]+)"', import_stmt)
        if not match:
            return None
        
        import_path = match.group(1)
        
        # Handle local imports
        if not import_path.startswith('http'):
            from_dir = from_file.parent
            potential_file = from_dir / f"{import_path}.go"
            if potential_file.exists():
                return potential_file
            
            # Try as directory
            potential_dir = from_dir / import_path
            if potential_dir.exists():
                # Look for .go files in directory
                go_files = list(potential_dir.glob("*.go"))
                if go_files:
                    return go_files[0]
        
        return None


class CallGraphBuilder:
    """Builds function call graph across files."""
    
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.call_graph: Dict[str, List[str]] = defaultdict(list)  # function -> [callers]
        self.function_defs: Dict[str, Tuple[Path, int]] = {}  # function -> (file, line)
        self.import_resolver = ImportResolver(project_root)
    
    def build_python_call_graph(self, filepath: Path, content: str):
        """Build call graph for Python file."""
        try:
            tree = ast.parse(content)
            
            class CallVisitor(ast.NodeVisitor):
                def __init__(self, builder, filepath):
                    self.builder = builder
                    self.filepath = filepath
                    self.current_function = None
                
                def visit_FunctionDef(self, node):
                    old_func = self.current_function
                    func_name = f"{self.filepath}::{node.name}"
                    self.current_function = func_name
                    self.builder.function_defs[func_name] = (self.filepath, node.lineno)
                    self.generic_visit(node)
                    self.current_function = old_func
                
                def visit_Call(self, node):
                    if isinstance(node.func, ast.Name):
                        called_func = node.func.id
                        if self.current_function:
                            self.builder.call_graph[called_func].append(self.current_function)
                    elif isinstance(node.func, ast.Attribute):
                        # Method call: obj.method()
                        if self.current_function:
                            method_name = node.func.attr
                            self.builder.call_graph[method_name].append(self.current_function)
                    self.generic_visit(node)
            
            visitor = CallVisitor(self, filepath)
            visitor.visit(tree)
        except Exception:
            pass
    
    def get_callers(self, function_name: str) -> List[str]:
        """Get all functions that call the given function."""
        return self.call_graph.get(function_name, [])


class ClassHierarchyAnalyzer:
    """Analyzes class inheritance and method overrides."""
    
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.class_hierarchy: Dict[str, List[str]] = {}  # class -> [parent classes]
        self.class_methods: Dict[str, List[str]] = {}  # class -> [methods]
    
    def analyze_python_classes(self, filepath: Path, content: str):
        """Analyze Python class hierarchy."""
        try:
            tree = ast.parse(content)
            
            class ClassVisitor(ast.NodeVisitor):
                def __init__(self, analyzer, filepath):
                    self.analyzer = analyzer
                    self.filepath = filepath
                
                def visit_ClassDef(self, node):
                    class_name = f"{self.filepath}::{node.name}"
                    bases = []
                    for base in node.bases:
                        if isinstance(base, ast.Name):
                            bases.append(base.id)
                    
                    self.analyzer.class_hierarchy[class_name] = bases
                    
                    methods = []
                    for item in node.body:
                        if isinstance(item, ast.FunctionDef):
                            methods.append(item.name)
                    
                    self.analyzer.class_methods[class_name] = methods
                    self.generic_visit(node)
            
            visitor = ClassVisitor(self, filepath)
            visitor.visit(tree)
        except Exception:
            pass
    
    def get_parent_classes(self, class_name: str) -> List[str]:
        """Get parent classes for a given class."""
        return self.class_hierarchy.get(class_name, [])
    
    def get_methods(self, class_name: str) -> List[str]:
        """Get methods for a given class."""
        return self.class_methods.get(class_name, [])


class ProjectScanner:
    """Scans entire project with multi-file analysis."""
    
    def __init__(self, project_path: Path):
        self.project_path = Path(project_path)
        self.ast_cache: Dict[Path, Any] = {}
        self.file_contents: Dict[Path, str] = {}
        self.import_resolver = ImportResolver(self.project_path)
        self.call_graph_builder = CallGraphBuilder(self.project_path)
        self.class_analyzer = ClassHierarchyAnalyzer(self.project_path)
        self.taint_tracker = TaintTracker()
    
    def collect_project_files(self, max_kb: int = 300) -> List[Tuple[Path, str, str]]:
        """Collect all source files in project."""
        files = []
        skip_dirs = {'.git', '__pycache__', 'node_modules', '.venv', 'venv', 
                     'dist', 'build', '.next', 'target', '.tox', 'vendor', '.idea'}
        
        for filepath in self.project_path.rglob('*'):
            if filepath.is_file():
                # Skip if in skip directory
                if any(skip in filepath.parts for skip in skip_dirs):
                    continue
                
                # Check file size
                try:
                    size_kb = filepath.stat().st_size / 1024
                    if size_kb > max_kb:
                        continue
                except Exception:
                    continue
                
                # Detect language
                language = detect_language(filepath, "")
                if language == "Unknown":
                    continue
                
                # Read content
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    files.append((filepath, language, content))
                except Exception:
                    continue
        
        return files
    
    def build_project_models(self):
        """Build call graph and class hierarchy for project."""
        files = self.collect_project_files()
        
        for filepath, language, content in files:
            self.file_contents[filepath] = content
            
            # Cache AST for Python files
            if language == "python":
                try:
                    tree = ast.parse(content)
                    self.ast_cache[filepath] = tree
                    self.call_graph_builder.build_python_call_graph(filepath, content)
                    self.class_analyzer.analyze_python_classes(filepath, content)
                except Exception:
                    pass
    
    def analyze(self) -> List[Finding]:
        """Perform project-wide taint analysis."""
        findings = []
        
        # Build project models
        self.build_project_models()
        
        # Analyze each file
        for filepath, language, content in self.file_contents.items():
            # Run taint analysis
            file_findings = self.taint_tracker.analyze(content, language, filepath)
            
            # Check for cross-file vulnerabilities
            for finding in file_findings:
                # Check if taint path spans multiple files (simplified)
                # In full implementation, would track across imports
                if finding.taint_path and len(finding.taint_path) > 1:
                    # Check if any step references different file
                    files_in_path = {step.file for step in finding.taint_path}
                    if len(files_in_path) > 1:
                        finding.cross_file = True
                        finding.affected_files = list(files_in_path)
            
            findings.extend(file_findings)
        
        return findings
    
    def get_file_ast(self, filepath: Path) -> Optional[Any]:
        """Get cached AST for file."""
        return self.ast_cache.get(filepath)
    
    def get_file_content(self, filepath: Path) -> Optional[str]:
        """Get cached content for file."""
        return self.file_contents.get(filepath)
