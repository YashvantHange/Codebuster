"""Scan history system for diff mode and baseline comparison."""

import sqlite3
import uuid
import hashlib
import subprocess
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Set, Any
from datetime import datetime
from dataclasses import dataclass, asdict

try:
    from codebuster.cb_core import Finding
except ImportError:
    from cb_core import Finding


@dataclass
class ScanRecord:
    """Represents a scan record in the database."""
    id: str
    timestamp: str
    target: str
    modules: str  # JSON string
    elapsed_s: float
    total: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class ScanHistory:
    """Manages scan history in SQLite database."""
    
    def __init__(self, db_path: Optional[str] = None):
        """Initialize scan history database."""
        if db_path:
            self.db_path = Path(db_path).expanduser()
        else:
            # Default location: ~/.codebuster/history.db
            self.db_path = Path.home() / ".codebuster" / "history.db"
        
        # Ensure directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Initialize database
        self._init_database()
    
    def _init_database(self):
        """Create database tables if they don't exist."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        # Scans table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id          TEXT PRIMARY KEY,
                timestamp   TEXT NOT NULL,
                target      TEXT,
                modules     TEXT,
                elapsed_s   REAL,
                total       INTEGER,
                critical    INTEGER DEFAULT 0,
                high        INTEGER DEFAULT 0,
                medium      INTEGER DEFAULT 0,
                low         INTEGER DEFAULT 0
            )
        """)
        
        # Findings table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id          TEXT PRIMARY KEY,
                scan_id     TEXT REFERENCES scans(id),
                severity    TEXT,
                title       TEXT,
                module      TEXT,
                rule_id     TEXT,
                cwe         TEXT,
                owasp       TEXT,
                file        TEXT,
                url         TEXT,
                line        INTEGER,
                snippet     TEXT,
                description TEXT,
                remediation TEXT,
                cvss        REAL,
                cve         TEXT,
                fingerprint TEXT
            )
        """)
        
        # File hashes table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS file_hashes (
                file_path     TEXT PRIMARY KEY,
                file_hash     TEXT,
                last_modified REAL,
                last_scan_id  TEXT
            )
        """)
        
        conn.commit()
        conn.close()
    
    def _fingerprint(self, finding: Finding) -> str:
        """Generate fingerprint for a finding."""
        key = f"{finding.rule_id}:{finding.file}:{finding.line}"
        return hashlib.md5(key.encode()).hexdigest()[:16]
    
    def save_scan(self, findings: List[Finding], target: str, modules: List[str],
                  elapsed_s: float) -> str:
        """Save scan results to database."""
        scan_id = str(uuid.uuid4())
        timestamp = datetime.now().isoformat()
        
        # Count by severity
        sev_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        # Insert scan record
        import json
        cursor.execute("""
            INSERT INTO scans (id, timestamp, target, modules, elapsed_s, total, 
                            critical, high, medium, low)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, timestamp, target, json.dumps(modules), elapsed_s, len(findings),
            sev_counts['CRITICAL'], sev_counts['HIGH'], sev_counts['MEDIUM'], sev_counts['LOW']
        ))
        
        # Insert findings
        for finding in findings:
            fp = self._fingerprint(finding)
            cursor.execute("""
                INSERT INTO findings (id, scan_id, severity, title, module, rule_id,
                                    cwe, owasp, file, url, line, snippet, description,
                                    remediation, cvss, cve, fingerprint)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.id, scan_id, finding.severity, finding.title, finding.module,
                finding.rule_id, finding.cwe, finding.owasp, str(finding.file) if finding.file else None,
                finding.url, finding.line, finding.snippet[:500] if finding.snippet else None,
                finding.description[:1000] if finding.description else None,
                finding.remediation[:1000] if finding.remediation else None,
                finding.cvss, finding.cve, fp
            ))
        
        conn.commit()
        conn.close()
        
        return scan_id
    
    def get_last_scan_id(self) -> Optional[str]:
        """Get the most recent scan ID."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        result = cursor.execute(
            "SELECT id FROM scans ORDER BY timestamp DESC LIMIT 1"
        ).fetchone()
        conn.close()
        return result[0] if result else None
    
    def get_baseline_scan(self, baseline_id: str) -> List[Dict[str, Any]]:
        """Get findings from a baseline scan."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        results = cursor.execute(
            "SELECT fingerprint FROM findings WHERE scan_id = ?", (baseline_id,)
        ).fetchall()
        conn.close()
        return [row[0] for row in results]
    
    def get_diff(self, current_findings: List[Finding], baseline_id: Optional[str] = None) -> Tuple[List[Finding], Set[str], List[Finding]]:
        """Get diff between current findings and baseline."""
        if not baseline_id:
            baseline_id = self.get_last_scan_id()
        
        if not baseline_id:
            # No baseline - all findings are new
            return current_findings, set(), []
        
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        # Get previous fingerprints
        prev_fps = set(row[0] for row in cursor.execute(
            "SELECT fingerprint FROM findings WHERE scan_id = ?", (baseline_id,)
        ).fetchall())
        
        conn.close()
        
        # Get current fingerprints
        curr_fps = {self._fingerprint(f): f for f in current_findings}
        
        # New findings (in current but not in previous)
        new_findings = [f for fp, f in curr_fps.items() if fp not in prev_fps]
        
        # Fixed findings (in previous but not in current)
        fixed_fps = prev_fps - set(curr_fps.keys())
        
        # Unchanged findings (in both)
        unchanged = [f for fp, f in curr_fps.items() if fp in prev_fps]
        
        return new_findings, fixed_fps, unchanged
    
    def list_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        """List recent scans."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        results = cursor.execute("""
            SELECT id, timestamp, target, total, critical, high, medium, low
            FROM scans ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        
        scans = []
        for row in results:
            scans.append({
                'id': row[0],
                'timestamp': row[1],
                'target': row[2],
                'total': row[3],
                'critical': row[4],
                'high': row[5],
                'medium': row[6],
                'low': row[7],
            })
        return scans


class FileHasher:
    """Computes and stores file hashes for change detection."""
    
    def __init__(self, db_path: Optional[str] = None):
        """Initialize file hasher."""
        if db_path:
            self.db_path = Path(db_path).expanduser()
        else:
            self.db_path = Path.home() / ".codebuster" / "history.db"
    
    def compute_hash(self, filepath: Path) -> str:
        """Compute SHA256 hash of file."""
        try:
            content = filepath.read_bytes()
            return hashlib.sha256(content).hexdigest()
        except Exception:
            return ""
    
    def get_stored_hash(self, filepath: str) -> Optional[str]:
        """Get stored hash for a file."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        result = cursor.execute(
            "SELECT file_hash FROM file_hashes WHERE file_path = ?", (filepath,)
        ).fetchone()
        conn.close()
        return result[0] if result else None
    
    def save_hash(self, filepath: str, file_hash: str, scan_id: str):
        """Save file hash."""
        import os
        mtime = os.path.getmtime(filepath) if os.path.exists(filepath) else 0
        
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO file_hashes (file_path, file_hash, last_modified, last_scan_id)
            VALUES (?, ?, ?, ?)
        """, (filepath, file_hash, mtime, scan_id))
        conn.commit()
        conn.close()


class ChangedFileDetector:
    """Detects changed files using git or file hashes."""
    
    def __init__(self, db_path: Optional[str] = None):
        """Initialize changed file detector."""
        self.hasher = FileHasher(db_path)
    
    def get_changed_files_git(self, repo_path: str) -> List[str]:
        """Get changed files using git."""
        try:
            result = subprocess.run(
                ["git", "diff", "--name-only", "HEAD"],
                capture_output=True, text=True, cwd=repo_path,
                timeout=10
            )
            if result.returncode == 0:
                return [f.strip() for f in result.stdout.strip().split('\n') if f.strip()]
        except Exception:
            pass
        return []
    
    def get_changed_files_hashes(self, filepaths: List[Path], scan_id: str) -> List[Path]:
        """Get changed files by comparing hashes."""
        changed = []
        for filepath in filepaths:
            stored_hash = self.hasher.get_stored_hash(str(filepath))
            current_hash = self.hasher.compute_hash(filepath)
            
            if stored_hash and stored_hash != current_hash:
                changed.append(filepath)
            
            # Update hash
            if current_hash:
                self.hasher.save_hash(str(filepath), current_hash, scan_id)
        
        return changed


class DiffMode:
    """Filters findings based on diff/baseline mode."""
    
    def __init__(self, history: ScanHistory):
        """Initialize diff mode."""
        self.history = history
    
    def filter_new_findings(self, findings: List[Finding], baseline_id: Optional[str] = None) -> List[Finding]:
        """Filter to show only new findings."""
        new_findings, fixed_fps, unchanged = self.history.get_diff(findings, baseline_id)
        return new_findings
    
    def get_comparison_stats(self, findings: List[Finding], baseline_id: Optional[str] = None) -> Dict[str, Any]:
        """Get comparison statistics."""
        new_findings, fixed_fps, unchanged = self.history.get_diff(findings, baseline_id)
        return {
            'new': len(new_findings),
            'fixed': len(fixed_fps),
            'unchanged': len(unchanged),
            'total_current': len(findings),
            'total_previous': len(fixed_fps) + len(unchanged)
        }
