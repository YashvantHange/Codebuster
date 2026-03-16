"""Rule indexing layer for fast rule lookup at scale.

Provides three indexes built at rule-load time:
  1. Language index   – rules grouped by target language
  2. Severity index   – rules grouped by severity
  3. Keyword index    – rule IDs mapped from short identifier tokens
                        extracted from each rule's pattern

The keyword index is the critical performance optimisation: when scanning
a line of code, we extract tokens from that line and look up only the
candidate rule IDs that contain those tokens, instead of iterating all N
rules.  This keeps scan time sub-linear as the rule set grows from
hundreds to thousands.
"""

import re
from typing import Dict, List, Set, Optional, Any
from collections import defaultdict


# Tokens shorter than this are ignored (too generic)
_MIN_TOKEN_LEN = 3

# Regex to extract identifier-like tokens from a pattern string
_TOKEN_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{2,}')


class RuleIndex:
    """Pre-computed indexes over a list of rule dicts."""

    def __init__(self, rules: Optional[List[Dict[str, Any]]] = None):
        # Primary stores
        self.rules_by_id: Dict[str, dict] = {}
        self.rules_by_lang: Dict[str, List[dict]] = defaultdict(list)
        self.rules_by_sev: Dict[str, List[dict]] = defaultdict(list)
        self.rules_by_engine: Dict[str, List[dict]] = defaultdict(list)
        # Keyword -> set of rule IDs
        self.keyword_index: Dict[str, Set[str]] = defaultdict(set)
        # All rule IDs
        self.all_ids: Set[str] = set()

        if rules:
            self.build(rules)

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self, rules: List[Dict[str, Any]]):
        """(Re-)build all indexes from *rules*."""
        self.rules_by_id.clear()
        self.rules_by_lang.clear()
        self.rules_by_sev.clear()
        self.rules_by_engine.clear()
        self.keyword_index.clear()
        self.all_ids.clear()

        for rule in rules:
            rid = rule.get("id", "")
            if not rid:
                continue

            self.rules_by_id[rid] = rule
            self.all_ids.add(rid)

            # Language index
            for lang in (rule.get("langs") or []):
                self.rules_by_lang[lang].append(rule)

            # Multi-language rules (no langs field) go into a special bucket
            if not rule.get("langs"):
                self.rules_by_lang["_any"].append(rule)

            # Severity index
            sev = rule.get("sev", "MEDIUM").upper()
            self.rules_by_sev[sev].append(rule)

            # Engine index
            engine = rule.get("engine", "regex")
            self.rules_by_engine[engine].append(rule)

            # Keyword index
            self._index_keywords(rule)

    def _index_keywords(self, rule: dict):
        """Extract identifier tokens from the pattern and index them."""
        rid = rule.get("id", "")
        pat = rule.get("pattern") or rule.get("pat") or ""

        # Explicit keywords field (highest quality)
        explicit = rule.get("keywords") or []
        for kw in explicit:
            self.keyword_index[kw.lower()].add(rid)

        # Auto-extract from pattern
        tokens = _TOKEN_RE.findall(pat)
        for tok in tokens:
            low = tok.lower()
            # Skip very common regex metacharacter words
            if low in {"the", "and", "for", "not", "with", "this", "from",
                        "has", "are", "was", "but", "all", "any", "can",
                        "had", "her", "one", "our", "out", "you", "day"}:
                continue
            if len(low) >= _MIN_TOKEN_LEN:
                self.keyword_index[low].add(rid)

        # Also index from title
        title = rule.get("title", "")
        for tok in _TOKEN_RE.findall(title):
            low = tok.lower()
            if len(low) >= _MIN_TOKEN_LEN:
                self.keyword_index[low].add(rid)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_rules_for_language(self, language: str) -> List[dict]:
        """Return rules applicable to *language* (+ language-agnostic ones)."""
        lang_rules = self.rules_by_lang.get(language, [])
        any_rules = self.rules_by_lang.get("_any", [])
        return lang_rules + any_rules

    def get_rules_for_severity(self, min_severity: str) -> List[dict]:
        """Return rules at or above *min_severity*."""
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        threshold = order.get(min_severity.upper(), 3)
        result = []
        for sev, idx in order.items():
            if idx <= threshold:
                result.extend(self.rules_by_sev.get(sev, []))
        return result

    def get_candidate_rules(self, line: str, language: str) -> List[dict]:
        """Return rules likely to match *line* using the keyword index.

        Falls back to all language-applicable rules if no keywords match.
        """
        tokens = set(_TOKEN_RE.findall(line.lower()))
        candidate_ids: Set[str] = set()

        for tok in tokens:
            ids = self.keyword_index.get(tok)
            if ids:
                candidate_ids.update(ids)

        if not candidate_ids:
            # No keyword hits — fall back to full language set
            return self.get_rules_for_language(language)

        # Filter to language-applicable rules only
        lang_ids = {r.get("id") for r in self.get_rules_for_language(language)}
        final_ids = candidate_ids & lang_ids

        return [self.rules_by_id[rid] for rid in final_ids if rid in self.rules_by_id]

    def get_rules_for_engine(self, engine: str) -> List[dict]:
        """Return all rules tagged for *engine*."""
        return self.rules_by_engine.get(engine, [])

    @property
    def total_rules(self) -> int:
        return len(self.all_ids)

    def stats(self) -> Dict[str, Any]:
        """Return summary statistics."""
        return {
            "total_rules": self.total_rules,
            "languages": {lang: len(rules) for lang, rules in self.rules_by_lang.items()},
            "severities": {sev: len(rules) for sev, rules in self.rules_by_sev.items()},
            "engines": {eng: len(rules) for eng, rules in self.rules_by_engine.items()},
            "keyword_entries": len(self.keyword_index),
        }
