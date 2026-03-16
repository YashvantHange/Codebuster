"""Report generator supporting HTML, SARIF, JSON, and Markdown formats."""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

try:
    from codebuster.cb_core import Finding, C, SEV_ORDER
except ImportError:
    from cb_core import Finding, C, SEV_ORDER


def generate_report(findings: List[Finding], output_path: str, fmt: str,
                    target: str, scan_meta: Dict[str, Any]) -> None:
    """
    Generate security report in specified format.
    
    Args:
        findings: List of Finding objects
        output_path: Output file path
        fmt: Format ('html', 'sarif', 'json', 'markdown')
        target: Scan target (path or URL)
        scan_meta: Scan metadata (modules_run, elapsed_time, etc.)
    """
    if fmt == 'html':
        _generate_html(findings, output_path, target, scan_meta)
    elif fmt == 'sarif':
        _generate_sarif(findings, output_path, target, scan_meta)
    elif fmt == 'json':
        _generate_json(findings, output_path, target, scan_meta)
    elif fmt == 'markdown':
        _generate_markdown(findings, output_path, target, scan_meta)
    else:
        raise ValueError(f"Unknown format: {fmt}")


def _render_taint_path(finding: Finding) -> str:
    """Render taint path HTML for a finding."""
    if not finding.taint_path:
        return ""
    
    steps_html = []
    for step in finding.taint_path:
        step_class = step.operation.lower()
        steps_html.append(f"""
            <div class="taint-step {step_class}">
                <div class="taint-step-operation">[{step.operation}] {step.file}:{step.line}</div>
                <div class="taint-step-description">{step.description}</div>
                {f'<div class="taint-step-code">{step.code_snippet[:200]}</div>' if step.code_snippet else ''}
            </div>
        """)
    
    return f"""
        <div class="taint-path">
            <h4>🔍 Taint Propagation Path</h4>
            {''.join(steps_html)}
        </div>
    """


def _generate_html(findings: List[Finding], output_path: str, target: str,
                   scan_meta: Dict[str, Any]) -> None:
    """Generate HTML report with dark theme."""
    # Count by severity
    counts = {sev: 0 for sev in SEV_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    
    # Count by module
    module_counts = {}
    for f in findings:
        module_counts[f.module] = module_counts.get(f.module, 0) + 1
    
    # Determine verdict
    if counts.get('CRITICAL', 0) > 0:
        verdict = 'CRITICAL'
        verdict_color = '#ff4444'
    elif counts.get('HIGH', 0) > 0:
        verdict = 'HIGH'
        verdict_color = '#ff6666'
    elif counts.get('MEDIUM', 0) > 0:
        verdict = 'MEDIUM'
        verdict_color = '#ffaa00'
    elif counts.get('LOW', 0) > 0:
        verdict = 'LOW'
        verdict_color = '#00aaff'
    else:
        verdict = 'CLEAN'
        verdict_color = '#00ff88'
    
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Codebuster Security Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: #0a0c10;
            color: #c9d1d9;
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 30px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            color: #58a6ff;
            font-size: 32px;
            margin-bottom: 10px;
        }}
        .header-info {{
            display: flex;
            gap: 30px;
            margin-top: 20px;
            flex-wrap: wrap;
        }}
        .header-info div {{
            color: #8b949e;
        }}
        .verdict {{
            display: inline-block;
            padding: 8px 16px;
            border-radius: 4px;
            font-weight: bold;
            background: {verdict_color};
            color: #0a0c10;
            margin-top: 10px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 20px;
        }}
        .stat-card h3 {{
            color: #58a6ff;
            margin-bottom: 15px;
            font-size: 14px;
            text-transform: uppercase;
        }}
        .stat-bar {{
            display: flex;
            gap: 4px;
            margin-top: 10px;
        }}
        .stat-bar div {{
            height: 20px;
            border-radius: 2px;
        }}
        .bar-critical {{ background: #ff4444; }}
        .bar-high {{ background: #ff6666; }}
        .bar-medium {{ background: #ffaa00; }}
        .bar-low {{ background: #00aaff; }}
        .bar-info {{ background: #8b949e; }}
        .filters {{
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }}
        .filter-btn {{
            padding: 8px 16px;
            background: #21262d;
            border: 1px solid #30363d;
            color: #c9d1d9;
            border-radius: 4px;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .filter-btn:hover {{
            background: #30363d;
        }}
        .filter-btn.active {{
            background: #58a6ff;
            color: #0a0c10;
        }}
        .findings {{
            display: grid;
            gap: 20px;
        }}
        .finding-card {{
            background: #161b22;
            border-left: 4px solid;
            border-left-color: var(--severity-color);
            border-radius: 8px;
            padding: 20px;
            border: 1px solid #30363d;
        }}
        .finding-card.critical {{ border-left-color: #ff4444; }}
        .finding-card.high {{ border-left-color: #ff6666; }}
        .finding-card.medium {{ border-left-color: #ffaa00; }}
        .finding-card.low {{ border-left-color: #00aaff; }}
        .finding-card.info {{ border-left-color: #8b949e; }}
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: start;
            margin-bottom: 15px;
        }}
        .finding-title {{
            color: #58a6ff;
            font-size: 18px;
            font-weight: bold;
        }}
        .severity-badge {{
            padding: 4px 12px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: #ff4444; color: #0a0c10; }}
        .badge-high {{ background: #ff6666; color: #0a0c10; }}
        .badge-medium {{ background: #ffaa00; color: #0a0c10; }}
        .badge-low {{ background: #00aaff; color: #0a0c10; }}
        .badge-info {{ background: #8b949e; color: #0a0c10; }}
        .finding-meta {{
            display: flex;
            gap: 15px;
            margin-bottom: 15px;
            flex-wrap: wrap;
        }}
        .meta-tag {{
            padding: 4px 8px;
            background: #21262d;
            border-radius: 4px;
            font-size: 12px;
            color: #8b949e;
        }}
        .finding-location {{
            color: #8b949e;
            margin-bottom: 15px;
        }}
        .finding-snippet {{
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 4px;
            padding: 15px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            color: #c9d1d9;
            margin-bottom: 15px;
            overflow-x: auto;
        }}
        .finding-description {{
            margin-bottom: 15px;
            color: #c9d1d9;
        }}
        .finding-remediation {{
            background: #1c2128;
            border-left: 3px solid #00ff88;
            padding: 15px;
            border-radius: 4px;
            color: #c9d1d9;
        }}
        .finding-remediation strong {{
            color: #00ff88;
        }}
        .taint-path {{
            margin-top: 15px;
            padding: 15px;
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 4px;
        }}
        .taint-path h4 {{
            color: #58a6ff;
            margin-bottom: 10px;
        }}
        .taint-step {{
            margin: 10px 0;
            padding: 10px;
            background: #161b22;
            border-left: 3px solid #58a6ff;
            border-radius: 4px;
        }}
        .taint-step.source {{
            border-left-color: #ff4444;
        }}
        .taint-step.sink {{
            border-left-color: #ff6666;
        }}
        .taint-step.sanitize {{
            border-left-color: #00ff88;
        }}
        .taint-step-operation {{
            font-weight: bold;
            color: #58a6ff;
            margin-bottom: 5px;
        }}
        .taint-step-description {{
            color: #8b949e;
            font-size: 12px;
            margin-bottom: 5px;
        }}
        .taint-step-code {{
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #c9d1d9;
            background: #0a0c10;
            padding: 5px;
            border-radius: 2px;
        }}
        .hidden {{
            display: none;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Codebuster Security Report</h1>
            <div class="header-info">
                <div><strong>Target:</strong> {target}</div>
                <div><strong>Timestamp:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                <div><strong>Total Findings:</strong> {len(findings)}</div>
            </div>
            <div class="verdict">Verdict: {verdict}</div>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <h3>Severity Distribution</h3>
                <div class="stat-bar">
                    <div class="bar-critical" style="flex: {counts.get('CRITICAL', 0)}"></div>
                    <div class="bar-high" style="flex: {counts.get('HIGH', 0)}"></div>
                    <div class="bar-medium" style="flex: {counts.get('MEDIUM', 0)}"></div>
                    <div class="bar-low" style="flex: {counts.get('LOW', 0)}"></div>
                    <div class="bar-info" style="flex: {counts.get('INFO', 0)}"></div>
                </div>
            </div>
            <div class="stat-card">
                <h3>Total Findings</h3>
                <div style="font-size: 32px; font-weight: bold; color: #58a6ff;">{len(findings)}</div>
                <div style="margin-top: 10px;">
                    <div>Critical: {counts.get('CRITICAL', 0)}</div>
                    <div>High: {counts.get('HIGH', 0)}</div>
                    <div>Medium: {counts.get('MEDIUM', 0)}</div>
                    <div>Low: {counts.get('LOW', 0)}</div>
                    <div>Info: {counts.get('INFO', 0)}</div>
                </div>
            </div>
            <div class="stat-card">
                <h3>By Module</h3>
                <div style="margin-top: 10px;">
                    {''.join(f'<div>{module}: {count}</div>' for module, count in module_counts.items())}
                </div>
            </div>
        </div>
        
        <div class="filters">
            <button class="filter-btn active" onclick="filterFindings('all')">All</button>
            <button class="filter-btn" onclick="filterFindings('CRITICAL')">Critical</button>
            <button class="filter-btn" onclick="filterFindings('HIGH')">High</button>
            <button class="filter-btn" onclick="filterFindings('MEDIUM')">Medium</button>
            <button class="filter-btn" onclick="filterFindings('LOW')">Low</button>
            <button class="filter-btn" onclick="filterFindings('SAST')">SAST</button>
            <button class="filter-btn" onclick="filterFindings('DAST')">DAST</button>
            <button class="filter-btn" onclick="filterFindings('SCA')">SCA</button>
            <button class="filter-btn" onclick="filterFindings('Secrets')">Secrets</button>
            <button class="filter-btn" onclick="filterFindings('Nuclei')">Nuclei</button>
        </div>
        
        <div class="findings">
"""
    
    # Add finding cards
    for f in findings:
        sev_lower = f.severity.lower()
        meta_tags = []
        if f.module:
            meta_tags.append(f'<span class="meta-tag">Module: {f.module}</span>')
        if f.cve:
            meta_tags.append(f'<span class="meta-tag">CVE: {f.cve}</span>')
        if f.cwe:
            meta_tags.append(f'<span class="meta-tag">CWE: {f.cwe}</span>')
        if f.owasp:
            meta_tags.append(f'<span class="meta-tag">OWASP: {f.owasp}</span>')
        if f.cvss:
            meta_tags.append(f'<span class="meta-tag">CVSS: {f.cvss}</span>')
        if f.confidence:
            meta_tags.append(f'<span class="meta-tag">Confidence: {f.confidence}</span>')
        
        location = ''
        if f.file and f.line:
            location = f'File: {f.file}:{f.line}'
        elif f.file:
            location = f'File: {f.file}'
        elif f.url:
            location = f'URL: {f.url}'
        
        snippet_html = ''
        if f.snippet:
            snippet_html = f'<div class="finding-snippet">{f.snippet}</div>'
        
        html += f"""
            <div class="finding-card {sev_lower}" data-severity="{f.severity}" data-module="{f.module}">
                <div class="finding-header">
                    <div class="finding-title">{f.title}</div>
                    <div class="severity-badge badge-{sev_lower}">{f.severity}</div>
                </div>
                <div class="finding-meta">
                    {''.join(meta_tags)}
                </div>
                <div class="finding-location">{location}</div>
                {snippet_html}
                <div class="finding-description">{f.description}</div>
                <div class="finding-remediation">
                    <strong>Remediation:</strong> {f.remediation}
                </div>
                {_render_taint_path(f) if f.taint_path else ''}
            </div>
"""
    
    html += """
        </div>
    </div>
    
    <script>
        function filterFindings(filter) {
            const cards = document.querySelectorAll('.finding-card');
            const buttons = document.querySelectorAll('.filter-btn');
            
            buttons.forEach(btn => {
                if (btn.textContent === filter || (filter === 'all' && btn.textContent === 'All')) {
                    btn.classList.add('active');
                } else {
                    btn.classList.remove('active');
                }
            });
            
            cards.forEach(card => {
                if (filter === 'all') {
                    card.classList.remove('hidden');
                } else {
                    const severity = card.getAttribute('data-severity');
                    const module = card.getAttribute('data-module');
                    if (severity === filter || module === filter) {
                        card.classList.remove('hidden');
                    } else {
                        card.classList.add('hidden');
                    }
                }
            });
        }
    </script>
</body>
</html>
"""
    
    Path(output_path).write_text(html, encoding='utf-8')


def _generate_sarif(findings: List[Finding], output_path: str, target: str,
                   scan_meta: Dict[str, Any]) -> None:
    """Generate SARIF 2.1.0 report."""
    # Map severity to SARIF level
    def sev_to_level(severity: str) -> str:
        if severity in ['CRITICAL', 'HIGH']:
            return 'error'
        elif severity == 'MEDIUM':
            return 'warning'
        elif severity == 'LOW':
            return 'note'
        else:
            return 'none'
    
    # Build rules dictionary
    rules = {}
    for f in findings:
        rule_id = f.rule_id or f.id
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "cwe": f.cwe,
                    "owasp": f.owasp
                }
            }
    
    # Build results
    results = []
    for f in findings:
        result = {
            "ruleId": f.rule_id or f.id,
            "level": sev_to_level(f.severity),
            "message": {
                "text": f.title
            },
            "locations": []
        }
        
        if f.file and f.line:
            result["locations"].append({
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.file
                    },
                    "region": {
                        "startLine": f.line,
                        "startColumn": f.col or 1
                    }
                }
            })
        elif f.url:
            result["locations"].append({
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.url
                    }
                }
            })
        
        results.append(result)
    
    sarif = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Codebuster",
                        "version": "2.0.0",
                        "rules": list(rules.values())
                    }
                },
                "results": results
            }
        ]
    }
    
    Path(output_path).write_text(json.dumps(sarif, indent=2), encoding='utf-8')


def _generate_json(findings: List[Finding], output_path: str, target: str,
                  scan_meta: Dict[str, Any]) -> None:
    """Generate JSON report."""
    counts = {sev: 0 for sev in SEV_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    
    report = {
        "tool": "codebuster",
        "version": "2.0.0",
        "timestamp": datetime.now().isoformat(),
        "target": target,
        "meta": scan_meta,
        "summary": {
            "total": len(findings),
            "counts": counts
        },
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "title": f.title,
                "module": f.module,
                "rule_id": f.rule_id,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "file": f.file,
                "url": f.url,
                "line": f.line,
                "col": f.col,
                "snippet": f.snippet,
                "description": f.description,
                "remediation": f.remediation,
                "confidence": f.confidence,
                "cvss": f.cvss,
                "cve": f.cve,
                "tags": f.tags,
                "language": f.language,
                "taint_path": [
                    {
                        "file": str(step.file),
                        "line": step.line,
                        "operation": step.operation,
                        "description": step.description,
                        "code_snippet": step.code_snippet
                    }
                    for step in (f.taint_path or [])
                ],
                "cross_file": f.cross_file,
                "affected_files": [str(af) for af in (f.affected_files or [])]
            }
            for f in findings
        ]
    }
    
    Path(output_path).write_text(json.dumps(report, indent=2), encoding='utf-8')


def _generate_markdown(findings: List[Finding], output_path: str, target: str,
                       scan_meta: Dict[str, Any]) -> None:
    """Generate Markdown report."""
    counts = {sev: 0 for sev in SEV_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    
    md = f"""# Codebuster Security Report

**Target:** {target}  
**Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  
**Total Findings:** {len(findings)}

## Summary

| Severity | Count |
|----------|-------|
| Critical | {counts.get('CRITICAL', 0)} |
| High | {counts.get('HIGH', 0)} |
| Medium | {counts.get('MEDIUM', 0)} |
| Low | {counts.get('LOW', 0)} |
| Info | {counts.get('INFO', 0)} |

## Findings

"""
    
    for f in findings:
        md += f"""### {f.title} [{f.id}]

**Severity:** {f.severity}  
**Module:** {f.module}  
**Rule ID:** {f.rule_id or 'N/A'}

| Field | Value |
|-------|-------|
| CWE | {f.cwe or 'N/A'} |
| OWASP | {f.owasp or 'N/A'} |
| CVE | {f.cve or 'N/A'} |
| CVSS | {f.cvss or 'N/A'} |
| Confidence | {f.confidence} |
| Location | {f.file or f.url or 'N/A'}{f':{f.line}' if f.line else ''} |

**Description:**  
{f.description}

**Remediation:**  
{f.remediation}

---
"""
    
    Path(output_path).write_text(md, encoding='utf-8')
