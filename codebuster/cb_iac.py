"""Infrastructure as Code (IaC) Scanner Plugin.

Scans Terraform (.tf), Kubernetes manifests (.yaml/.yml),
Dockerfiles, CloudFormation templates, and Ansible playbooks
for security misconfigurations.

Rules are loaded from rules/iac/ YAML packs with fallback
to built-in bootstrap rules.
"""

import re
from pathlib import Path
from typing import List, Dict, Any, Optional

try:
    from codebuster.cb_core import Finding, C
except ImportError:
    from cb_core import Finding, C

try:
    from codebuster.cb_plugins import ScanPlugin
except ImportError:
    from cb_plugins import ScanPlugin

# Module counter
_IAC_COUNTER = 0


def _next_id() -> str:
    global _IAC_COUNTER
    _IAC_COUNTER += 1
    return f"IAC-{_IAC_COUNTER:04d}"


# =========================================================================
# Built-in IaC rules (bootstrap)
# =========================================================================

IAC_RULES = [
    # --- Terraform ---
    {
        "id": "IAC-TF-001", "sev": "HIGH",
        "title": "Terraform: S3 bucket without encryption",
        "cwe": "CWE-311", "owasp": "A02:2021",
        "desc": "S3 bucket created without server-side encryption.",
        "fix": "Add server_side_encryption_configuration block.",
        "file_glob": "*.tf",
        "pattern": r'resource\s+"aws_s3_bucket"\s+"\w+"',
        "must_not": [r"server_side_encryption_configuration"],
        "engine": "semantic",
    },
    {
        "id": "IAC-TF-002", "sev": "CRITICAL",
        "title": "Terraform: Security group allows 0.0.0.0/0 ingress",
        "cwe": "CWE-284", "owasp": "A01:2021",
        "desc": "Security group allows unrestricted inbound traffic.",
        "fix": "Restrict cidr_blocks to specific IP ranges.",
        "file_glob": "*.tf",
        "pattern": r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
    },
    {
        "id": "IAC-TF-003", "sev": "HIGH",
        "title": "Terraform: RDS instance without encryption",
        "cwe": "CWE-311", "owasp": "A02:2021",
        "desc": "RDS instance created without storage encryption.",
        "fix": "Set storage_encrypted = true.",
        "file_glob": "*.tf",
        "pattern": r'resource\s+"aws_db_instance"',
        "must_not": [r"storage_encrypted\s*=\s*true"],
        "engine": "semantic",
    },
    {
        "id": "IAC-TF-004", "sev": "HIGH",
        "title": "Terraform: Hardcoded secret in variable default",
        "cwe": "CWE-798", "owasp": "A07:2021",
        "desc": "Variable default value contains potential secret.",
        "fix": "Remove default value; use terraform.tfvars or env vars.",
        "file_glob": "*.tf",
        "pattern": r'default\s*=\s*"[A-Za-z0-9+/=]{20,}"',
    },
    {
        "id": "IAC-TF-005", "sev": "MEDIUM",
        "title": "Terraform: Logging not enabled",
        "cwe": "CWE-778", "owasp": "A09:2021",
        "desc": "Resource created without access logging enabled.",
        "fix": "Enable logging for audit and compliance.",
        "file_glob": "*.tf",
        "pattern": r'resource\s+"aws_(s3_bucket|elb|alb|cloudfront)"',
        "must_not": [r"logging"],
        "engine": "semantic",
    },
    # --- Dockerfile ---
    {
        "id": "IAC-DOCKER-001", "sev": "HIGH",
        "title": "Dockerfile: Running as root",
        "cwe": "CWE-250", "owasp": "A05:2021",
        "desc": "Container runs as root user by default.",
        "fix": "Add USER non-root before CMD/ENTRYPOINT.",
        "file_glob": "Dockerfile*",
        "pattern": r"^FROM\s+",
        "must_not": [r"^USER\s+(?!root)"],
        "engine": "semantic",
    },
    {
        "id": "IAC-DOCKER-002", "sev": "MEDIUM",
        "title": "Dockerfile: Using latest tag",
        "cwe": "CWE-829", "owasp": "A08:2021",
        "desc": "FROM uses :latest tag which is mutable and unpredictable.",
        "fix": "Pin to a specific image version/digest.",
        "file_glob": "Dockerfile*",
        "pattern": r"^FROM\s+\S+:latest",
    },
    {
        "id": "IAC-DOCKER-003", "sev": "HIGH",
        "title": "Dockerfile: ADD instead of COPY",
        "cwe": "CWE-829", "owasp": "A08:2021",
        "desc": "ADD can auto-extract archives and fetch URLs; use COPY.",
        "fix": "Replace ADD with COPY unless extraction is intended.",
        "file_glob": "Dockerfile*",
        "pattern": r"^ADD\s+",
    },
    {
        "id": "IAC-DOCKER-004", "sev": "CRITICAL",
        "title": "Dockerfile: Hardcoded secret in ENV",
        "cwe": "CWE-798", "owasp": "A07:2021",
        "desc": "ENV instruction contains a potential secret value.",
        "fix": "Use Docker secrets or --env-file instead.",
        "file_glob": "Dockerfile*",
        "pattern": r"^ENV\s+\w*(?:PASSWORD|SECRET|KEY|TOKEN)\w*\s*=\s*\S+",
    },
    {
        "id": "IAC-DOCKER-005", "sev": "MEDIUM",
        "title": "Dockerfile: EXPOSE with high port",
        "cwe": "CWE-16", "owasp": "A05:2021",
        "desc": "Exposing unnecessary ports increases attack surface.",
        "fix": "Only expose ports required by the application.",
        "file_glob": "Dockerfile*",
        "pattern": r"^EXPOSE\s+(?:22|23|3389|5900)\b",
    },
    # --- Kubernetes ---
    {
        "id": "IAC-K8S-001", "sev": "CRITICAL",
        "title": "K8s: Container running as privileged",
        "cwe": "CWE-250", "owasp": "A05:2021",
        "desc": "Pod/container with privileged: true has full host access.",
        "fix": "Set privileged: false in securityContext.",
        "file_glob": "*.yaml",
        "pattern": r"privileged:\s*true",
    },
    {
        "id": "IAC-K8S-002", "sev": "HIGH",
        "title": "K8s: Container running as root",
        "cwe": "CWE-250", "owasp": "A05:2021",
        "desc": "Pod/container runs as root (UID 0).",
        "fix": "Set runAsNonRoot: true in securityContext.",
        "file_glob": "*.yaml",
        "pattern": r"runAsUser:\s*0",
    },
    {
        "id": "IAC-K8S-003", "sev": "MEDIUM",
        "title": "K8s: No resource limits",
        "cwe": "CWE-770", "owasp": "A05:2021",
        "desc": "Container without resource limits can consume all node resources.",
        "fix": "Add resources.limits.cpu and resources.limits.memory.",
        "file_glob": "*.yaml",
        "pattern": r"containers:",
        "must_not": [r"resources:"],
        "engine": "semantic",
    },
    {
        "id": "IAC-K8S-004", "sev": "HIGH",
        "title": "K8s: Secret in plain text",
        "cwe": "CWE-312", "owasp": "A02:2021",
        "desc": "Kubernetes Secret with data not base64 encoded.",
        "fix": "Use stringData or base64-encode the values.",
        "file_glob": "*.yaml",
        "pattern": r"kind:\s*Secret[\s\S]*?data:[\s\S]*?(?:password|token|key):\s*['\"]?\w",
    },
    {
        "id": "IAC-K8S-005", "sev": "HIGH",
        "title": "K8s: hostNetwork enabled",
        "cwe": "CWE-284", "owasp": "A05:2021",
        "desc": "Pod shares host network namespace, bypassing network policies.",
        "fix": "Set hostNetwork: false unless absolutely required.",
        "file_glob": "*.yaml",
        "pattern": r"hostNetwork:\s*true",
    },
    # --- CloudFormation ---
    {
        "id": "IAC-CFN-001", "sev": "CRITICAL",
        "title": "CloudFormation: Hardcoded password in template",
        "cwe": "CWE-798", "owasp": "A07:2021",
        "desc": "Password hardcoded in CloudFormation template.",
        "fix": "Use NoEcho parameter or AWS Secrets Manager reference.",
        "file_glob": "*.yaml",
        "pattern": r"(?:Password|MasterUserPassword):\s*['\"]?\w{8,}",
    },
    {
        "id": "IAC-CFN-002", "sev": "HIGH",
        "title": "CloudFormation: S3 bucket public ACL",
        "cwe": "CWE-284", "owasp": "A01:2021",
        "desc": "S3 bucket with public-read or public-read-write ACL.",
        "fix": "Set AccessControl to Private.",
        "file_glob": "*.yaml",
        "pattern": r"AccessControl:\s*(?:PublicRead|PublicReadWrite)",
    },
    # --- Ansible ---
    {
        "id": "IAC-ANSIBLE-001", "sev": "CRITICAL",
        "title": "Ansible: Plaintext password in playbook",
        "cwe": "CWE-798", "owasp": "A07:2021",
        "desc": "Password stored in plaintext in Ansible playbook.",
        "fix": "Use ansible-vault to encrypt sensitive values.",
        "file_glob": "*.yaml",
        "pattern": r"(?:password|ansible_ssh_pass|ansible_become_pass):\s*['\"]?\w{6,}",
    },
    {
        "id": "IAC-ANSIBLE-002", "sev": "MEDIUM",
        "title": "Ansible: Shell/command module without validation",
        "cwe": "CWE-78", "owasp": "A03:2021",
        "desc": "Using shell/command module with variable input.",
        "fix": "Use specific Ansible modules instead of shell/command.",
        "file_glob": "*.yaml",
        "pattern": r"(?:shell|command):\s*.*\{\{",
    },
]


# =========================================================================
# IaC Scanner
# =========================================================================

class IaCScanner:
    """Scans IaC files for security misconfigurations."""

    def __init__(self, extra_rules: Optional[List[Dict]] = None):
        self.rules = IAC_RULES.copy()
        if extra_rules:
            self.rules.extend(extra_rules)
        self.compiled = {}
        self._compile_patterns()

    def _compile_patterns(self):
        for rule in self.rules:
            pat = rule.get("pattern", "")
            if pat:
                try:
                    flags = re.MULTILINE | re.IGNORECASE
                    self.compiled[rule["id"]] = re.compile(pat, flags)
                except re.error:
                    pass

    def scan_file(self, filepath: str, content: str) -> List[Finding]:
        findings = []
        path_obj = Path(filepath)
        fname = path_obj.name

        for rule in self.rules:
            # Check file glob
            file_glob = rule.get("file_glob", "")
            if file_glob:
                from fnmatch import fnmatch
                if not fnmatch(fname, file_glob):
                    continue

            engine = rule.get("engine", "regex")
            compiled = self.compiled.get(rule["id"])
            if not compiled:
                continue

            if engine == "semantic":
                # Semantic: pattern must match + must_not patterns must NOT match
                if not compiled.search(content):
                    continue
                must_not = rule.get("must_not", [])
                blocked = False
                for mn in must_not:
                    try:
                        if re.search(mn, content, re.MULTILINE | re.IGNORECASE):
                            blocked = True
                            break
                    except re.error:
                        pass
                if blocked:
                    continue
                # Report at first match location
                m = compiled.search(content)
                line_num = content[:m.start()].count("\n") + 1 if m else 0
            else:
                # Simple regex match
                m = compiled.search(content)
                if not m:
                    continue
                line_num = content[:m.start()].count("\n") + 1

            lines = content.split("\n")
            start = max(0, line_num - 2)
            end = min(len(lines), line_num + 2)
            snippet = "\n".join(lines[start:end])

            findings.append(Finding(
                id=_next_id(),
                severity=rule.get("sev", "MEDIUM"),
                title=rule.get("title", "IaC Misconfiguration"),
                module="IaC",
                rule_id=rule["id"],
                cwe=rule.get("cwe", ""),
                owasp=rule.get("owasp", ""),
                file=str(filepath),
                line=line_num,
                snippet=snippet,
                description=rule.get("desc", ""),
                remediation=rule.get("fix", ""),
                confidence="HIGH",
                tags=rule.get("tags", ["iac"]),
                language="iac",
            ))

        return findings


# =========================================================================
# IaC Plugin (for PluginRegistry)
# =========================================================================

class IaCPlugin(ScanPlugin):
    name = "IaC"
    description = "Infrastructure as Code Scanner (Terraform, K8s, Dockerfile)"
    target_type = "path"

    def scan(self, targets, config=None, **kwargs):
        max_size = kwargs.get("max_size", 300)
        verbosity = kwargs.get("verbosity", 0)

        scanner = IaCScanner()
        findings = []

        iac_extensions = {".tf", ".yaml", ".yml", ".json"}
        iac_names = {"Dockerfile", "docker-compose.yaml", "docker-compose.yml",
                     "Vagrantfile", "Jenkinsfile"}
        skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv",
                     "dist", "build", ".next", "target", ".tox", "vendor"}

        for target in targets:
            target_path = Path(target)
            if target_path.is_file():
                files = [target_path]
            elif target_path.is_dir():
                files = list(target_path.rglob("*"))
            else:
                continue

            for fp in files:
                if not fp.is_file():
                    continue
                if any(sd in fp.parts for sd in skip_dirs):
                    continue
                if fp.suffix.lower() not in iac_extensions and fp.name not in iac_names:
                    continue
                try:
                    size_kb = fp.stat().st_size / 1024
                    if size_kb > max_size:
                        continue
                    content = fp.read_text(encoding="utf-8", errors="ignore")
                    file_findings = scanner.scan_file(str(fp), content)
                    findings.extend(file_findings)
                    if verbosity >= 2 and file_findings:
                        print(f"    {fp}: {len(file_findings)} finding(s)")
                except Exception:
                    continue

        return findings
