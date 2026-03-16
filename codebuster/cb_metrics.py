"""Performance monitoring and metrics collection for Codebuster."""

import time
import sys
import os
from contextlib import contextmanager
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


@dataclass
class ModuleMetrics:
    """Metrics for a single module."""
    module_name: str
    start_time: float = 0.0
    end_time: float = 0.0
    duration: float = 0.0
    files_scanned: int = 0
    findings_count: int = 0
    memory_peak_mb: float = 0.0
    memory_current_mb: float = 0.0
    rules_executed: int = 0
    cache_hits: int = 0
    cache_misses: int = 0


@dataclass
class FileMetrics:
    """Metrics for a single file scan."""
    file_path: str
    language: str
    duration: float
    findings_count: int
    size_kb: float


@dataclass
class PerformanceMetrics:
    """Aggregated performance metrics."""
    total_duration: float = 0.0
    modules: Dict[str, ModuleMetrics] = field(default_factory=dict)
    files: List[FileMetrics] = field(default_factory=list)
    memory_peak_mb: float = 0.0
    memory_start_mb: float = 0.0
    memory_end_mb: float = 0.0
    total_files_scanned: int = 0
    total_findings: int = 0


class PerformanceMonitor:
    """Context manager for timing operations."""
    
    def __init__(self, name: str, metrics_collector: Optional['MetricsCollector'] = None):
        self.name = name
        self.metrics_collector = metrics_collector
        self.start_time = None
        self.end_time = None
    
    def __enter__(self):
        self.start_time = time.time()
        if self.metrics_collector:
            self.metrics_collector.start_module(self.name, self.start_time)
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.end_time = time.time()
        duration = self.end_time - self.start_time
        if self.metrics_collector:
            self.metrics_collector.end_module(self.name, self.end_time, duration)
        return False
    
    @property
    def duration(self) -> float:
        """Get duration in seconds."""
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        elif self.start_time:
            return time.time() - self.start_time
        return 0.0


class MemoryTracker:
    """Tracks memory usage."""
    
    def __init__(self):
        self.process = None
        if HAS_PSUTIL:
            try:
                self.process = psutil.Process(os.getpid())
            except Exception:
                pass
    
    def get_current_mb(self) -> float:
        """Get current memory usage in MB."""
        if not self.process:
            return 0.0
        try:
            info = self.process.memory_info()
            return info.rss / (1024 * 1024)  # Convert to MB
        except Exception:
            return 0.0
    
    def get_peak_mb(self) -> float:
        """Get peak memory usage in MB."""
        if not self.process:
            return 0.0
        try:
            info = self.process.memory_info()
            return info.peak_wss / (1024 * 1024) if hasattr(info, 'peak_wss') else info.rss / (1024 * 1024)
        except Exception:
            return self.get_current_mb()


class MetricsCollector:
    """Collects and aggregates performance metrics."""
    
    def __init__(self):
        self.metrics = PerformanceMetrics()
        self.memory_tracker = MemoryTracker()
        self.metrics.memory_start_mb = self.memory_tracker.get_current_mb()
        self.current_modules: Dict[str, ModuleMetrics] = {}
    
    def start_module(self, module_name: str, start_time: float):
        """Start tracking a module."""
        module_metrics = ModuleMetrics(
            module_name=module_name,
            start_time=start_time,
            memory_current_mb=self.memory_tracker.get_current_mb()
        )
        self.current_modules[module_name] = module_metrics
    
    def end_module(self, module_name: str, end_time: float, duration: float):
        """End tracking a module."""
        if module_name not in self.current_modules:
            return
        
        module_metrics = self.current_modules[module_name]
        module_metrics.end_time = end_time
        module_metrics.duration = duration
        module_metrics.memory_current_mb = self.memory_tracker.get_current_mb()
        module_metrics.memory_peak_mb = self.memory_tracker.get_peak_mb()
        
        self.metrics.modules[module_name] = module_metrics
        del self.current_modules[module_name]
    
    def record_file_scan(self, file_path: str, language: str, duration: float,
                        findings_count: int, size_kb: float):
        """Record metrics for a single file scan."""
        file_metrics = FileMetrics(
            file_path=file_path,
            language=language,
            duration=duration,
            findings_count=findings_count,
            size_kb=size_kb
        )
        self.metrics.files.append(file_metrics)
        self.metrics.total_files_scanned += 1
        self.metrics.total_findings += findings_count
    
    def update_module_findings(self, module_name: str, count: int):
        """Update findings count for a module."""
        if module_name in self.metrics.modules:
            self.metrics.modules[module_name].findings_count = count
    
    def update_module_files(self, module_name: str, count: int):
        """Update files scanned count for a module."""
        if module_name in self.metrics.modules:
            self.metrics.modules[module_name].files_scanned = count
    
    def finalize(self):
        """Finalize metrics collection."""
        self.metrics.memory_end_mb = self.memory_tracker.get_current_mb()
        self.metrics.memory_peak_mb = self.memory_tracker.get_peak_mb()
        
        # Calculate total duration
        if self.metrics.modules:
            total_start = min(m.start_time for m in self.metrics.modules.values() if m.start_time > 0)
            total_end = max(m.end_time for m in self.metrics.modules.values() if m.end_time > 0)
            self.metrics.total_duration = total_end - total_start if total_end > total_start else 0.0
    
    def get_metrics(self) -> PerformanceMetrics:
        """Get collected metrics."""
        return self.metrics


class PerformanceReport:
    """Generates performance reports."""
    
    def __init__(self, metrics: PerformanceMetrics):
        self.metrics = metrics
    
    def generate_console(self) -> str:
        """Generate console-formatted report."""
        lines = []
        lines.append("\n" + "="*80)
        lines.append("PERFORMANCE METRICS")
        lines.append("="*80)
        
        lines.append(f"\nTotal Duration: {self.metrics.total_duration:.2f}s")
        lines.append(f"Total Files Scanned: {self.metrics.total_files_scanned}")
        lines.append(f"Total Findings: {self.metrics.total_findings}")
        lines.append(f"Memory: {self.metrics.memory_start_mb:.1f} MB → {self.metrics.memory_end_mb:.1f} MB (Peak: {self.metrics.memory_peak_mb:.1f} MB)")
        
        lines.append("\nModule Breakdown:")
        lines.append("-" * 80)
        lines.append(f"{'Module':<15} {'Duration':<12} {'Files':<8} {'Findings':<10} {'Memory':<10}")
        lines.append("-" * 80)
        
        for module_name, module_metrics in self.metrics.modules.items():
            lines.append(
                f"{module_name:<15} {module_metrics.duration:>10.2f}s "
                f"{module_metrics.files_scanned:>6} {module_metrics.findings_count:>8} "
                f"{module_metrics.memory_peak_mb:>8.1f} MB"
            )
        
        # Top slowest files
        if self.metrics.files:
            slowest = sorted(self.metrics.files, key=lambda f: f.duration, reverse=True)[:10]
            lines.append("\nTop 10 Slowest Files:")
            lines.append("-" * 80)
            for file_metrics in slowest:
                lines.append(
                    f"{file_metrics.file_path:<50} {file_metrics.duration:>8.2f}s "
                    f"({file_metrics.language})"
                )
        
        lines.append("="*80)
        return "\n".join(lines)
    
    def generate_json(self) -> Dict[str, Any]:
        """Generate JSON-formatted report."""
        return {
            "timestamp": datetime.now().isoformat(),
            "total_duration": self.metrics.total_duration,
            "total_files_scanned": self.metrics.total_files_scanned,
            "total_findings": self.metrics.total_findings,
            "memory": {
                "start_mb": self.metrics.memory_start_mb,
                "end_mb": self.metrics.memory_end_mb,
                "peak_mb": self.metrics.memory_peak_mb,
            },
            "modules": {
                name: {
                    "duration": m.duration,
                    "files_scanned": m.files_scanned,
                    "findings_count": m.findings_count,
                    "memory_peak_mb": m.memory_peak_mb,
                }
                for name, m in self.metrics.modules.items()
            },
            "files": [
                {
                    "file_path": f.file_path,
                    "language": f.language,
                    "duration": f.duration,
                    "findings_count": f.findings_count,
                    "size_kb": f.size_kb,
                }
                for f in self.metrics.files
            ]
        }
    
    def generate_html(self) -> str:
        """Generate HTML-formatted report."""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Codebuster Performance Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #0a0c10; color: #c9d1d9; }}
        h1 {{ color: #58a6ff; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ border: 1px solid #30363d; padding: 8px; text-align: left; }}
        th {{ background: #161b22; color: #58a6ff; }}
        .metric {{ background: #0d1117; padding: 15px; margin: 10px 0; border-radius: 4px; }}
    </style>
</head>
<body>
    <h1>Codebuster Performance Report</h1>
    <div class="metric">
        <strong>Total Duration:</strong> {self.metrics.total_duration:.2f}s<br>
        <strong>Files Scanned:</strong> {self.metrics.total_files_scanned}<br>
        <strong>Findings:</strong> {self.metrics.total_findings}<br>
        <strong>Memory Peak:</strong> {self.metrics.memory_peak_mb:.1f} MB
    </div>
    <h2>Module Breakdown</h2>
    <table>
        <tr>
            <th>Module</th>
            <th>Duration</th>
            <th>Files</th>
            <th>Findings</th>
            <th>Memory Peak</th>
        </tr>
"""
        for module_name, module_metrics in self.metrics.modules.items():
            html += f"""
        <tr>
            <td>{module_name}</td>
            <td>{module_metrics.duration:.2f}s</td>
            <td>{module_metrics.files_scanned}</td>
            <td>{module_metrics.findings_count}</td>
            <td>{module_metrics.memory_peak_mb:.1f} MB</td>
        </tr>
"""
        html += """
    </table>
</body>
</html>
"""
        return html
