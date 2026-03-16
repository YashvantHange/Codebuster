"""Language detection and AST parsing utilities."""

import re
from pathlib import Path
from typing import Optional, Tuple, Any

# Try to import tree-sitter for advanced AST parsing
try:
    import tree_sitter
    HAS_TREE_SITTER = True
except ImportError:
    HAS_TREE_SITTER = False

# Supported file extensions mapping
SUPPORTED_EXTENSIONS = {
    # Python
    '.py': 'python',
    '.pyw': 'python',
    '.pyx': 'python',
    
    # JavaScript/TypeScript
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.mjs': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    
    # Java
    '.java': 'java',
    '.class': 'java',
    
    # Go
    '.go': 'go',
    
    # PHP
    '.php': 'php',
    '.phtml': 'php',
    '.php3': 'php',
    '.php4': 'php',
    '.php5': 'php',
    
    # Ruby
    '.rb': 'ruby',
    '.rbw': 'ruby',
    
    # C/C++
    '.c': 'c',
    '.h': 'c',
    '.cpp': 'cpp',
    '.cxx': 'cpp',
    '.cc': 'cpp',
    '.hpp': 'cpp',
    '.hxx': 'cpp',
    
    # C#
    '.cs': 'csharp',
    
    # Rust
    '.rs': 'rust',
    
    # Kotlin
    '.kt': 'kotlin',
    '.kts': 'kotlin',
    
    # Shell
    '.sh': 'shell',
    '.bash': 'shell',
    '.zsh': 'shell',
    '.fish': 'shell',
    
    # Config files
    '.yaml': 'yaml',
    '.yml': 'yaml',
    '.json': 'json',
    '.xml': 'xml',
    '.toml': 'toml',
    '.tf': 'terraform',
    '.tfvars': 'terraform',
    
    # Web
    '.html': 'html',
    '.htm': 'html',
    '.css': 'css',
    
    # SQL
    '.sql': 'sql',
    
    # Docker
    'Dockerfile': 'dockerfile',
    'docker-compose.yml': 'dockerfile',
    'docker-compose.yaml': 'dockerfile',
}

# Language keywords for content-based detection
LANGUAGE_KEYWORDS = {
    'python': [
        r'\bimport\s+\w+',
        r'\bfrom\s+\w+\s+import',
        r'\bdef\s+\w+\s*\(',
        r'\bclass\s+\w+',
        r'\bprint\s*\(',
        r'#!/usr/bin/env\s+python',
        r'#!/usr/bin/python',
    ],
    'javascript': [
        r'\bfunction\s+\w+\s*\(',
        r'\bconst\s+\w+\s*=',
        r'\blet\s+\w+\s*=',
        r'\bvar\s+\w+\s*=',
        r'\brequire\s*\(',
        r'\bmodule\.exports',
        r'#!/usr/bin/env\s+node',
    ],
    'typescript': [
        r'\binterface\s+\w+',
        r'\btype\s+\w+\s*=',
        r':\s*\w+\s*[=;]',
        r'<.*>',
    ],
    'java': [
        r'\bpublic\s+class\s+\w+',
        r'\bpackage\s+\w+',
        r'\bimport\s+\w+',
        r'@Override',
        r'@Deprecated',
    ],
    'go': [
        r'\bpackage\s+\w+',
        r'\bfunc\s+\w+\s*\(',
        r'\bimport\s+\(',
        r':=\s*\w+',
    ],
    'php': [
        r'<\?php',
        r'\$\w+\s*=',
        r'\bfunction\s+\w+\s*\(',
        r'\bclass\s+\w+',
    ],
    'ruby': [
        r'\bdef\s+\w+',
        r'\bclass\s+\w+',
        r'\bmodule\s+\w+',
        r'#!/usr/bin/env\s+ruby',
    ],
    'c': [
        r'#include\s*<',
        r'#include\s+"',
        r'\bint\s+main\s*\(',
        r'\breturn\s+\d+',
    ],
    'cpp': [
        r'#include\s*<',
        r'\bnamespace\s+\w+',
        r'\bstd::',
        r'\bclass\s+\w+\s*:',
    ],
    'csharp': [
        r'\bnamespace\s+\w+',
        r'\busing\s+\w+',
        r'\bpublic\s+class\s+\w+',
        r'\[.*\]',
    ],
    'rust': [
        r'\buse\s+\w+',
        r'\bfn\s+\w+\s*\(',
        r'\bstruct\s+\w+',
        r'\benum\s+\w+',
    ],
    'shell': [
        r'#!/bin/bash',
        r'#!/bin/sh',
        r'\$\w+',
        r'\bif\s+\[',
    ],
}


def detect_language(filepath: str, content: Optional[str] = None) -> str:
    """
    Detect programming language from filepath and optionally content.
    
    Args:
        filepath: Path to the file
        content: Optional file content for content-based detection
    
    Returns:
        Detected language name or 'unknown'
    """
    path = Path(filepath)
    
    # Check by extension first
    ext = path.suffix.lower()
    if ext in SUPPORTED_EXTENSIONS:
        return SUPPORTED_EXTENSIONS[ext]
    
    # Check by filename (for Dockerfile, etc.)
    filename = path.name.lower()
    if filename in SUPPORTED_EXTENSIONS:
        return SUPPORTED_EXTENSIONS[filename]
    
    # Content-based detection
    if content:
        # Check shebang
        first_line = content.split('\n')[0] if content else ''
        if first_line.startswith('#!'):
            if 'python' in first_line:
                return 'python'
            elif 'node' in first_line:
                return 'javascript'
            elif 'ruby' in first_line:
                return 'ruby'
            elif 'bash' in first_line or 'sh' in first_line:
                return 'shell'
        
        # Check language keywords
        for lang, patterns in LANGUAGE_KEYWORDS.items():
            matches = sum(1 for pattern in patterns if re.search(pattern, content, re.MULTILINE))
            if matches >= 2:  # At least 2 keyword matches
                return lang
        
        # Check for specific file patterns
        if 'package.json' in filename:
            return 'json'
        elif 'pom.xml' in filename:
            return 'xml'
        elif 'go.mod' in filename:
            return 'go'
        elif 'requirements.txt' in filename:
            return 'python'
        elif 'Gemfile' in filename:
            return 'ruby'
        elif 'Cargo.toml' in filename:
            return 'toml'
    
    return 'unknown'


def parse_ast_python(content: str) -> Optional[Any]:
    """Parse Python code using stdlib ast module."""
    try:
        import ast
        return ast.parse(content)
    except Exception:
        return None


def parse_ast_javascript(content: str) -> Optional[Any]:
    """Parse JavaScript code using regex patterns (fallback)."""
    # This is a simple regex-based parser for common patterns
    # For production, tree-sitter should be used
    patterns = {
        'function_calls': r'\b\w+\s*\(',
        'variable_assignments': r'\b(const|let|var)\s+\w+\s*=',
        'template_literals': r'`[^`]*`',
    }
    return {name: re.findall(pattern, content) for name, pattern in patterns.items()}


def parse_ast_java(content: str) -> Optional[Any]:
    """Parse Java code using regex patterns (fallback)."""
    patterns = {
        'method_calls': r'\b\w+\s*\([^)]*\)',
        'class_definitions': r'\b(public|private|protected)?\s*class\s+\w+',
        'imports': r'\bimport\s+[\w.]+',
    }
    return {name: re.findall(pattern, content) for name, pattern in patterns.items()}


def parse_ast_go(content: str) -> Optional[Any]:
    """Parse Go code using regex patterns (fallback)."""
    patterns = {
        'function_definitions': r'\bfunc\s+\w+\s*\(',
        'imports': r'\bimport\s+\([^)]+\)',
        'variable_declarations': r'\bvar\s+\w+',
    }
    return {name: re.findall(pattern, content) for name, pattern in patterns.items()}


def parse_ast(content: str, language: str) -> Optional[Any]:
    """
    Parse code AST based on language.
    
    Args:
        content: Source code content
        language: Programming language
    
    Returns:
        Parsed AST or None
    """
    if HAS_TREE_SITTER:
        # Use tree-sitter if available
        try:
            if language == 'python':
                from tree_sitter import Language, Parser
                # Would need to load tree-sitter-python here
                # For now, fall back to stdlib
                pass
        except Exception:
            pass
    
    # Fallback to language-specific parsers
    if language == 'python':
        return parse_ast_python(content)
    elif language in ['javascript', 'typescript']:
        return parse_ast_javascript(content)
    elif language == 'java':
        return parse_ast_java(content)
    elif language == 'go':
        return parse_ast_go(content)
    
    return None
