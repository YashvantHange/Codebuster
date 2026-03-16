"""Rule Engine abstraction layer for Codebuster.

Provides a unified interface for multiple analysis engines:
  - RegexEngine:    Fast pattern matching (default for all rules)
  - ASTEngine:      Python AST structural analysis
  - TaintEngine:    Data-flow / taint tracking
  - SemanticEngine: Multi-pattern AND/OR, proximity matching

Each rule's 'engine' field determines which engine evaluates it.
If omitted, defaults to 'regex'.
"""

import re
import ast
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Dict, Optional, Any

try:
    from codebuster.cb_core import Finding, C, TaintStep
except ImportError:
    from cb_core import Finding, C, TaintStep

try:
    import regex as _regex
    HAS_REGEX = True
except ImportError:
    import re as _regex
    HAS_REGEX = False

# ---------------------------------------------------------------------------
# Module counter (shared across engines for unique finding IDs)
# ---------------------------------------------------------------------------
_ENGINE_COUNTER = 0


def _next_engine_id() -> str:
    global _ENGINE_COUNTER
    _ENGINE_COUNTER += 1
    return f"ENG-{_ENGINE_COUNTER:04d}"


# =========================================================================
# Base class
# =========================================================================

class RuleEngine(ABC):
    """Abstract base for all rule-matching engines."""

    name: str = "base"

    @abstractmethod
    def can_handle(self, rule: dict) -> bool:
        """Return True if this engine can evaluate *rule*."""

    @abstractmethod
    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        """Run one rule against one file and return findings."""


# =========================================================================
# RegexEngine
# =========================================================================

class RegexEngine(RuleEngine):
    """Fast regex-based pattern matching (handles engine: regex)."""

    name = "regex"

    def __init__(self):
        self._cache: Dict[str, Any] = {}  # rule_id -> compiled pattern

    def can_handle(self, rule: dict) -> bool:
        engine = rule.get("engine", "regex")
        return engine == "regex" and bool(rule.get("pattern") or rule.get("pat"))

    # -- helpers ----------------------------------------------------------

    def _compile(self, rule: dict):
        """Compile and cache the pattern for *rule*."""
        rid = rule.get("id", "")
        if rid in self._cache:
            return self._cache[rid]
        pat = rule.get("pattern") or rule.get("pat") or ""
        if not pat:
            return None
        try:
            flags = _regex.MULTILINE | _regex.IGNORECASE if HAS_REGEX else re.MULTILINE | re.IGNORECASE
            compiled = _regex.compile(pat, flags)
            self._cache[rid] = compiled
            return compiled
        except Exception:
            self._cache[rid] = None
            return None

    # -- interface --------------------------------------------------------

    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        findings: List[Finding] = []
        compiled = self._compile(rule)
        if compiled is None:
            return findings

        neg_pat = rule.get("neg") or rule.get("neg_pattern")
        neg_compiled = None
        if neg_pat:
            try:
                neg_compiled = re.compile(neg_pat, re.IGNORECASE)
            except Exception:
                pass

        rule_langs = rule.get("langs") or []
        if rule_langs and language not in rule_langs:
            return findings

        for match in compiled.finditer(content):
            matched_text = match.group(0)

            # Negative lookahead
            if neg_compiled and neg_compiled.search(matched_text):
                continue

            line_num = content[:match.start()].count("\n") + 1

            # Build snippet (3 lines around match)
            lines = content.split("\n")
            start = max(0, line_num - 2)
            end = min(len(lines), line_num + 2)
            snippet = "\n".join(lines[start:end])

            findings.append(Finding(
                id=_next_engine_id(),
                severity=rule.get("sev", "MEDIUM"),
                title=rule.get("title", "Security issue"),
                module="SAST",
                rule_id=rule.get("id", ""),
                cwe=rule.get("cwe", ""),
                owasp=rule.get("owasp", ""),
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description=rule.get("desc", ""),
                remediation=rule.get("fix", ""),
                confidence="HIGH",
                tags=rule.get("tags", []),
                language=language,
            ))

        return findings


# =========================================================================
# ASTEngine
# =========================================================================

class ASTEngine(RuleEngine):
    """Python AST structural analysis (handles engine: ast)."""

    name = "ast"

    def can_handle(self, rule: dict) -> bool:
        return rule.get("engine") == "ast"

    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        findings: List[Finding] = []
        if language != "python":
            return findings  # AST engine currently supports Python only

        try:
            tree = ast.parse(content)
        except SyntaxError:
            return findings

        check_fn = rule.get("ast_check")
        if check_fn and callable(check_fn):
            # Rule provides a callable visitor
            findings.extend(check_fn(tree, content, filepath))
        else:
            # Structural pattern: look for specific AST node types
            node_type = rule.get("ast_node")
            attr_match = rule.get("ast_attr", {})
            if node_type:
                findings.extend(
                    self._walk_ast(tree, content, filepath, rule, node_type, attr_match)
                )

        return findings

    def _walk_ast(self, tree, content, filepath, rule, node_type, attr_match):
        findings = []
        lines = content.split("\n")
        for node in ast.walk(tree):
            if type(node).__name__ != node_type:
                continue
            # Check attribute matches
            match = True
            for attr, expected in attr_match.items():
                val = getattr(node, attr, None)
                if isinstance(expected, str):
                    if str(val) != expected:
                        match = False
                elif isinstance(expected, bool):
                    if bool(val) != expected:
                        match = False
            if not match:
                continue

            line_num = getattr(node, "lineno", 0)
            start = max(0, line_num - 2)
            end = min(len(lines), line_num + 2)
            snippet = "\n".join(lines[start:end])

            findings.append(Finding(
                id=_next_engine_id(),
                severity=rule.get("sev", "MEDIUM"),
                title=rule.get("title", "AST issue"),
                module="SAST",
                rule_id=rule.get("id", ""),
                cwe=rule.get("cwe", ""),
                owasp=rule.get("owasp", ""),
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description=rule.get("desc", ""),
                remediation=rule.get("fix", ""),
                confidence="HIGH",
                tags=rule.get("tags", []),
                language="python",
            ))
        return findings


# =========================================================================
# TaintEngine
# =========================================================================

class TaintEngine(RuleEngine):
    """Taint / data-flow tracking (handles engine: taint)."""

    name = "taint"

    def __init__(self):
        try:
            from codebuster.cb_taint import TaintTracker
        except ImportError:
            try:
                from cb_taint import TaintTracker
            except ImportError:
                TaintTracker = None
        self._tracker_cls = TaintTracker

    def can_handle(self, rule: dict) -> bool:
        return rule.get("engine") == "taint"

    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        if self._tracker_cls is None:
            return []
        tracker = self._tracker_cls()
        return tracker.analyze(content, language, filepath)


# =========================================================================
# SemanticEngine
# =========================================================================

class SemanticEngine(RuleEngine):
    """Multi-pattern AND/OR + proximity matching (handles engine: semantic)."""

    name = "semantic"

    def can_handle(self, rule: dict) -> bool:
        return rule.get("engine") == "semantic"

    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        findings: List[Finding] = []

        must = rule.get("must", [])        # all must match
        should = rule.get("should", [])    # at least one must match
        must_not = rule.get("must_not", [])  # none may match
        proximity = rule.get("proximity", 0)  # max line distance between must patterns

        rule_langs = rule.get("langs") or []
        if rule_langs and language not in rule_langs:
            return findings

        lines = content.split("\n")

        # Check must_not first (quick reject)
        for pat in must_not:
            try:
                if re.search(pat, content, re.IGNORECASE | re.MULTILINE):
                    return findings
            except Exception:
                pass

        # Check should (at least one match)
        if should:
            any_match = False
            for pat in should:
                try:
                    if re.search(pat, content, re.IGNORECASE | re.MULTILINE):
                        any_match = True
                        break
                except Exception:
                    pass
            if not any_match:
                return findings

        # Check must (all must match)
        must_locations: List[List[int]] = []
        for pat in must:
            try:
                matches = list(re.finditer(pat, content, re.IGNORECASE | re.MULTILINE))
                if not matches:
                    return findings  # One must pattern didn't match -> fail
                match_lines = [content[:m.start()].count("\n") + 1 for m in matches]
                must_locations.append(match_lines)
            except Exception:
                return findings

        if not must_locations:
            return findings

        # Check proximity if specified
        if proximity > 0 and len(must_locations) > 1:
            # Find a set of lines (one per must pattern) that are all within proximity
            found_cluster = False
            for anchor_line in must_locations[0]:
                all_close = True
                for other_lines in must_locations[1:]:
                    if not any(abs(anchor_line - ol) <= proximity for ol in other_lines):
                        all_close = False
                        break
                if all_close:
                    found_cluster = True
                    report_line = anchor_line
                    break
            if not found_cluster:
                return findings
        else:
            report_line = must_locations[0][0] if must_locations else 1

        start = max(0, report_line - 2)
        end = min(len(lines), report_line + 2)
        snippet = "\n".join(lines[start:end])

        findings.append(Finding(
            id=_next_engine_id(),
            severity=rule.get("sev", "MEDIUM"),
            title=rule.get("title", "Semantic issue"),
            module="SAST",
            rule_id=rule.get("id", ""),
            cwe=rule.get("cwe", ""),
            owasp=rule.get("owasp", ""),
            file=str(filepath),
            line=report_line,
            snippet=snippet,
            description=rule.get("desc", ""),
            remediation=rule.get("fix", ""),
            confidence="MEDIUM",
            tags=rule.get("tags", []),
            language=language,
        ))

        return findings


# =========================================================================
# Engine Dispatcher
# =========================================================================

class EngineDispatcher:
    """Routes each rule to the correct engine based on its 'engine' field."""

    def __init__(self):
        self.engines: List[RuleEngine] = [
            RegexEngine(),
            ASTEngine(),
            TaintEngine(),
            SemanticEngine(),
        ]
        self._engine_map: Dict[str, RuleEngine] = {e.name: e for e in self.engines}

    def get_engine(self, rule: dict) -> Optional[RuleEngine]:
        """Return the engine that should handle *rule*."""
        engine_name = rule.get("engine", "regex")
        engine = self._engine_map.get(engine_name)
        if engine and engine.can_handle(rule):
            return engine
        # Fallback: try each engine
        for eng in self.engines:
            if eng.can_handle(rule):
                return eng
        return None

    def evaluate(self, rule: dict, content: str, filepath: Path,
                 language: str) -> List[Finding]:
        """Evaluate a single rule against a file using the appropriate engine."""
        engine = self.get_engine(rule)
        if engine is None:
            return []
        return engine.evaluate(rule, content, filepath, language)

    def evaluate_batch(self, rules: List[dict], content: str, filepath: Path,
                       language: str) -> List[Finding]:
        """Evaluate many rules against one file."""
        findings: List[Finding] = []
        for rule in rules:
            findings.extend(self.evaluate(rule, content, filepath, language))
        return findings
