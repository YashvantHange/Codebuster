"""Main CLI entry point for Codebuster (Nmap-style interface)."""

import sys
import time
import argparse
from pathlib import Path
from typing import List, Set, Dict
from urllib.parse import urlparse

try:
    from codebuster.cb_core import Finding, C, BANNER, print_finding, print_summary, section, disable_color
except ImportError:
    from cb_core import Finding, C, BANNER, print_finding, print_summary, section, disable_color

try:
    from codebuster.cb_sast import SASTScanner, collect_files as sast_collect_files
except ImportError:
    from cb_sast import SASTScanner, collect_files as sast_collect_files

try:
    from codebuster.cb_secrets import SecretScanner, collect_files as secrets_collect_files
except ImportError:
    from cb_secrets import SecretScanner, collect_files as secrets_collect_files

try:
    from codebuster.cb_sca import SCAScanner
except ImportError:
    from cb_sca import SCAScanner

try:
    from codebuster.cb_dast import DASTEngine
except ImportError:
    from cb_dast import DASTEngine

try:
    from codebuster.cb_nuclei import NucleiEngine, SCRIPT_MAP
except ImportError:
    from cb_nuclei import NucleiEngine, SCRIPT_MAP

try:
    from codebuster.cb_report import generate_report
except ImportError:
    from cb_report import generate_report

try:
    from codebuster import __version__
except ImportError:
    __version__ = "2.0.0"

try:
    from codebuster.cb_config import ConfigLoader, RuleManager, CustomRuleLoader
except ImportError:
    from cb_config import ConfigLoader, RuleManager, CustomRuleLoader

# Timing profiles
TIMING = {
    1: {"max_pages": 10, "timeout": 15, "label": "Sneaky"},
    2: {"max_pages": 25, "timeout": 10, "label": "Polite"},
    3: {"max_pages": 50, "timeout": 8, "label": "Normal"},
    4: {"max_pages": 100, "timeout": 5, "label": "Aggressive"},
    5: {"max_pages": 200, "timeout": 3, "label": "Insane"},
}


def deduplicate(findings: List[Finding]) -> List[Finding]:
    """Remove duplicate findings."""
    seen = set()
    unique = []
    
    for f in findings:
        key = (f.module, f.rule_id, f.file, f.line, f.url)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    
    return unique


def _check_optional_features() -> Dict[str, bool]:
    """Check which optional features are available."""
    features = {}
    
    try:
        import aiohttp
        features['async'] = True
    except ImportError:
        features['async'] = False
    
    try:
        import tree_sitter
        features['ast'] = True
    except ImportError:
        features['ast'] = False
    
    return features


def _handle_rules_command(args):
    """Handle 'codebuster rules <action>' subcommands."""
    from codebuster.cb_updater import list_rules, validate_rules, update_rules, update_sca_db
    
    action = args.targets[1] if len(args.targets) > 1 else "list"
    custom_dir = Path(args.custom_rules) if args.custom_rules else None
    
    if action == "list":
        list_rules(custom_dir, verbose=(args.verbosity >= 1))
    elif action == "validate":
        ok = validate_rules(custom_dir)
        if not ok:
            sys.exit(1)
    elif action == "update":
        update_rules()
    elif action == "update-sca":
        update_sca_db()
    else:
        print(f"Unknown rules action: {action}")
        print("Available: list, validate, update, update-sca")
        sys.exit(1)


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog='codebuster',
        description='Multi-language CLI security tool combining SAST, secrets scanning, SCA, DAST, and template-based scanning',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Positional arguments
    parser.add_argument('targets', nargs='*', help='Target files/directories or URLs to scan')
    
    # Scan technique flags
    parser.add_argument('-sS', '--sast', action='store_true', help='SAST scan only')
    parser.add_argument('-sC', '--secrets', action='store_true', help='Secrets scan only')
    parser.add_argument('-sD', '--sca', action='store_true', help='SCA scan only')
    parser.add_argument('-sW', '--dast', action='store_true', help='DAST scan only (requires URL)')
    parser.add_argument('-sN', '--nuclei', action='store_true', help='Nuclei scan only (requires URL)')
    parser.add_argument('-sA', '--all', action='store_true', help='All applicable scans')
    parser.add_argument('-A', '--aggressive', action='store_true', help='Aggressive: all modules + verbosity=2')
    
    # Timing
    parser.add_argument('-T', type=int, choices=[1, 2, 3, 4, 5], default=3,
                       help='Timing template (1=Sneaky, 2=Polite, 3=Normal, 4=Aggressive, 5=Insane)')
    
    # Output formats
    parser.add_argument('-oH', '--output-html', metavar='FILE', help='Output HTML report')
    parser.add_argument('-oJ', '--output-json', metavar='FILE', help='Output JSON report')
    parser.add_argument('-oS', '--output-sarif', metavar='FILE', help='Output SARIF report')
    parser.add_argument('-oN', '--output-markdown', metavar='FILE', help='Output Markdown report')
    parser.add_argument('-oA', '--output-all', metavar='BASE', help='Output all formats (BASE.html, BASE.json, BASE.sarif)')
    
    # Filtering
    parser.add_argument('--min-severity', choices=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
                       default='LOW', help='Minimum severity to report (default: LOW)')
    parser.add_argument('--fail-on', choices=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
                       help='Exit with code 1 if findings >= this severity')
    parser.add_argument('--exclude', nargs='+', help='Exclude modules (SAST, DAST, SCA, Secrets, Nuclei)')
    
    # Nuclei/DAST options
    parser.add_argument('--script', help='Nuclei script category (vuln, discovery, auth, etc.)')
    parser.add_argument('--script-args', help='Comma-separated Nuclei tags')
    parser.add_argument('--passive', action='store_true', help='DAST passive scan only')
    
    # Secrets options
    parser.add_argument('--no-git', action='store_true', help='Skip git history scanning')
    
    # General options
    parser.add_argument('--max-size', type=int, default=300, metavar='KB',
                       help='Maximum file size to scan in KB (default: 300)')
    parser.add_argument('--no-banner', action='store_true', help='Suppress banner')
    parser.add_argument('--no-color', action='store_true', help='Disable colored output')
    parser.add_argument('-v', '--verbosity', action='count', default=0, help='Increase verbosity')
    parser.add_argument('--stats', action='store_true', help='Show per-file finding counts')
    parser.add_argument('--list-rules', action='store_true', help='List all rules and exit')
    parser.add_argument('--list-scripts', action='store_true', help='List Nuclei script categories and exit')
    parser.add_argument('--version', action='store_true', help='Show version and exit')
    # Deep scanning flags
    parser.add_argument('--deep', action='store_true', help='Enable deep taint analysis (slower but more accurate)')
    parser.add_argument('--show-taint-paths', action='store_true', help='Display full taint propagation paths in findings')
    parser.add_argument('-j', '--jobs', type=int, default=0, metavar='N', 
                        help='Number of parallel jobs (0 = auto, default: number of CPU cores)')
    # Configuration flags
    parser.add_argument('--config', metavar='FILE', help='Configuration file path (YAML or JSON)')
    parser.add_argument('--custom-rules', metavar='DIR', help='Custom rules directory')
    # DAST flags
    parser.add_argument('--rate-limit', type=int, metavar='N', help='DAST requests per second (0 = no limit)')
    parser.add_argument('--user-agent', metavar='STRING', help='Custom user-agent string')
    parser.add_argument('--proxy', metavar='URL', help='Proxy URL (http://proxy:port)')
    parser.add_argument('--auth-type', choices=['basic', 'bearer', 'apikey'], help='Authentication type')
    parser.add_argument('--auth-user', metavar='USER', help='Authentication username')
    parser.add_argument('--auth-pass', metavar='PASS', help='Authentication password')
    parser.add_argument('--auth-token', metavar='TOKEN', help='Authentication token')
    
    # IaC scan flag
    parser.add_argument('-sI', '--iac', action='store_true', help='IaC scan only (Terraform, K8s, Docker)')
    # Profile flag
    parser.add_argument('--profile', choices=['fast', 'default', 'full'], default='default',
                       help='Scan profile (fast/default/full)')
    
    args = parser.parse_args()
    
    # Handle 'rules' subcommand (first positional arg)
    if args.targets and args.targets[0] == 'rules':
        _handle_rules_command(args)
        sys.exit(0)
    
    # Load configuration
    config_loader = ConfigLoader()
    if args.config:
        config = config_loader.load(args.config)
    else:
        config = config_loader.load()
    
    # Override config with CLI args
    if args.custom_rules:
        config.rules.custom_rules_dir = args.custom_rules
    if args.deep:
        config.scanning.deep_analysis = True
    if args.jobs > 0:
        config.scanning.parallel_jobs = args.jobs
    
    # Handle --no-color
    if args.no_color:
        disable_color()
    
    # Handle --version
    if args.version:
        print(f"Codebuster {__version__}")
        print(f"Python {sys.version.split()[0]} on {sys.platform}")
        features = _check_optional_features()
        if features.get('async'):
            print("Optional features: async")
        if features.get('ast'):
            print("Optional features: ast")
        sys.exit(0)
    
    # Handle --list-rules
    if args.list_rules:
        print("SAST Rules:")
        # Would list all SAST rules here
        print("Secrets Patterns:")
        # Would list all secret patterns here
        print("Nuclei Templates:")
        # Would list all templates here
        sys.exit(0)
    
    # Handle --list-scripts
    if args.list_scripts:
        print("Available script categories:")
        for category, tags in SCRIPT_MAP.items():
            if tags:
                print(f"  {category}: {', '.join(tags)}")
            else:
                print(f"  {category}: all")
        sys.exit(0)
    
    # Print banner
    if not args.no_banner:
        print(BANNER)
    
    # Separate targets into paths and URLs
    path_targets = []
    url_targets = []
    
    for target in args.targets:
        if target.startswith('http://') or target.startswith('https://'):
            url_targets.append(target)
        else:
            path_targets.append(target)
    
    # Determine which modules to run
    modules_to_run = []
    exclude_set = set(args.exclude or [])
    
    if args.aggressive:
        args.all = True
        args.verbosity = 2
    
    if args.sast or args.all:
        if 'SAST' not in exclude_set:
            modules_to_run.append('SAST')
    if args.secrets or args.all:
        if 'Secrets' not in exclude_set:
            modules_to_run.append('Secrets')
    if args.sca or args.all:
        if 'SCA' not in exclude_set:
            modules_to_run.append('SCA')
    if args.dast or args.all:
        if 'DAST' not in exclude_set:
            modules_to_run.append('DAST')
    if args.nuclei or args.all:
        if 'Nuclei' not in exclude_set:
            modules_to_run.append('Nuclei')
    if args.iac or args.all:
        if 'IaC' not in exclude_set:
            modules_to_run.append('IaC')
    
    # Smart defaults if no flags specified
    if not modules_to_run:
        if path_targets:
            modules_to_run = ['SAST', 'Secrets', 'SCA']
        if url_targets:
            modules_to_run = ['DAST', 'Nuclei']
        if path_targets and url_targets:
            modules_to_run = ['SAST', 'Secrets', 'SCA', 'DAST', 'Nuclei']
    
    # Warn and skip modules without required targets
    if 'DAST' in modules_to_run and not url_targets:
        print(f"{C.YELLOW}Warning: DAST requires URL targets. Skipping.{C.RESET}")
        modules_to_run.remove('DAST')
    
    if 'Nuclei' in modules_to_run and not url_targets:
        print(f"{C.YELLOW}Warning: Nuclei requires URL targets. Skipping.{C.RESET}")
        modules_to_run.remove('Nuclei')
    
    if ('SAST' in modules_to_run or 'Secrets' in modules_to_run or 'SCA' in modules_to_run) and not path_targets:
        print(f"{C.YELLOW}Warning: SAST/Secrets/SCA require path targets. Skipping.{C.RESET}")
        modules_to_run = [m for m in modules_to_run if m not in ['SAST', 'Secrets', 'SCA']]
    
    if not modules_to_run:
        print(f"{C.RED}Error: No valid targets for selected modules.{C.RESET}")
        sys.exit(1)
    
    # Print scan header (Nmap-style)
    timing_info = TIMING.get(args.T, TIMING[3])
    print(f"\n{C.BOLD}Starting Codebuster {__version__} at {time.strftime('%Y-%m-%d %H:%M:%S')} ({timing_info['label']} -T{args.T}){C.RESET}")
    
    # Show target information
    if path_targets:
        print(f"{C.CYAN}Scanning {len(path_targets)} path target(s):{C.RESET}")
        for target in path_targets[:5]:  # Show first 5
            print(f"  {target}")
        if len(path_targets) > 5:
            print(f"  ... and {len(path_targets) - 5} more")
    
    if url_targets:
        print(f"{C.CYAN}Scanning {len(url_targets)} URL target(s):{C.RESET}")
        for target in url_targets[:5]:  # Show first 5
            print(f"  {target}")
        if len(url_targets) > 5:
            print(f"  ... and {len(url_targets) - 5} more")
    
    print(f"{C.CYAN}Initiating {len(modules_to_run)} scan module(s) at {time.strftime('%H:%M:%S')}{C.RESET}\n")
    
    # Show performance hints
    features = _check_optional_features()
    if not features.get('async') and ('DAST' in modules_to_run or 'Nuclei' in modules_to_run):
        print(f"{C.YELLOW}Tip: Install codebuster[async] for 3-5x faster DAST scanning{C.RESET}\n")
    
    # Run scans
    all_findings = []
    start_time = time.time()
    
    # SAST
    if 'SAST' in modules_to_run:
        try:
            section("SAST Scan", C.CYAN)
            print(f"{C.YELLOW}Scanning source code files...{C.RESET}")
            
            # Load custom rules if specified
            custom_rules = []
            if config.rules.custom_rules_dir:
                rules_dir = Path(config.rules.custom_rules_dir).expanduser()
                if rules_dir.exists():
                    custom_rules = CustomRuleLoader.load_rules_from_dir(rules_dir)
            
            scanner = SASTScanner(config=config, custom_rules=custom_rules if custom_rules else None)
            
            # Determine if deep scanning is enabled
            deep_scan = args.deep or args.aggressive
            
            # Determine number of parallel jobs
            import multiprocessing
            import os
            if args.jobs > 0:
                num_jobs = args.jobs
            elif config.scanning.parallel_jobs > 0:
                num_jobs = config.scanning.parallel_jobs
            else:
                num_jobs = os.cpu_count() or 1
            # Cap at 8 workers to avoid overwhelming system
            num_jobs = min(num_jobs, 8)
            
            for target in path_targets:
                files = sast_collect_files(target, max_kb=args.max_size)
                print(f"  {C.CYAN}Discovered {len(files)} file(s) to scan{C.RESET}")
                
                if args.verbosity >= 1:
                    lang_counts = {}
                    for _, lang, _ in files:
                        lang_counts[lang] = lang_counts.get(lang, 0) + 1
                    for lang, count in sorted(lang_counts.items()):
                        print(f"    {lang}: {count} file(s)")
                
                sast_start = time.time()
                
                # Parallel scanning if multiple files and jobs > 1
                if len(files) > 1 and num_jobs > 1:
                    from codebuster.cb_sast import _scan_file_worker
                    
                    # Use spawn context on Windows for proper multiprocessing
                    if sys.platform == 'win32':
                        ctx = multiprocessing.get_context('spawn')
                    else:
                        ctx = multiprocessing
                    
                    try:
                        from tqdm import tqdm
                        HAS_TQDM = True
                    except ImportError:
                        HAS_TQDM = False
                        def tqdm(x, *args, **kwargs):
                            return x
                    
                    # Prepare arguments for worker function
                    scan_args = [(filepath, lang, content, deep_scan) for filepath, lang, content in files]
                    
                    with ctx.Pool(processes=num_jobs) as pool:
                        if args.verbosity >= 1:
                            results = []
                            if HAS_TQDM:
                                for result in tqdm(pool.imap(_scan_file_worker, scan_args), total=len(scan_args), desc="Scanning files"):
                                    results.append(result)
                            else:
                                results = pool.map(_scan_file_worker, scan_args)
                            
                            for i, findings in enumerate(results):
                                all_findings.extend(findings)
                                if args.verbosity >= 2 and findings:
                                    filepath, lang, _, _ = scan_args[i]
                                    print(f"  Scanned {filepath} ({lang}) - {len(findings)} findings")
                        else:
                            results = pool.map(_scan_file_worker, scan_args)
                            for findings in results:
                                all_findings.extend(findings)
                else:
                    # Sequential scanning
                    for filepath, lang, content in files:
                        findings = scanner.scan_file(filepath, lang, content, deep=deep_scan)
                        all_findings.extend(findings)
                        if args.verbosity >= 1:
                            print(f"  Scanned {filepath} ({lang})")
            
                sast_elapsed = time.time() - sast_start
                sast_count = len([f for f in all_findings if f.module == 'SAST'])
                print(f"  {C.GREEN}SAST scan completed in {sast_elapsed:.2f}s - {sast_count} finding(s) discovered{C.RESET}\n")
            
                # Deduplicate findings
                all_findings = scanner.deduplicate(all_findings)
        except Exception as e:
            print(f"{C.RED}Error in SAST scan: {e}{C.RESET}")
    
    # Secrets
    if 'Secrets' in modules_to_run:
        try:
            section("Secrets Scan", C.CYAN)
            
            # Load custom patterns
            custom_patterns = []
            if config.rules.custom_rules_dir:
                rules_dir = Path(config.rules.custom_rules_dir).expanduser()
                # Look for secret pattern files
                for pattern_file in rules_dir.glob("*secret*.yaml"):
                    custom_patterns.extend(CustomRuleLoader._load_file(pattern_file))
                for pattern_file in rules_dir.glob("*secret*.json"):
                    custom_patterns.extend(CustomRuleLoader._load_file(pattern_file))
            
            scanner = SecretScanner(config=config, custom_patterns=custom_patterns if custom_patterns else None)
            print(f"{C.YELLOW}Scanning for hardcoded credentials and secrets...{C.RESET}")
            secrets_start = time.time()
            total_files = 0
            
            for target in path_targets:
                files = secrets_collect_files(target, max_kb=args.max_size)
                total_files += len(files)
                print(f"  {C.CYAN}Scanning {len(files)} file(s) in {target}{C.RESET}")
                
                for filepath, content in files:
                    findings = scanner.scan_file(filepath, content)
                    all_findings.extend(findings)
                    if args.verbosity >= 2 and findings:
                        print(f"    Found {len(findings)} secret(s) in {filepath}")
                
                # Git history
                if not args.no_git:
                    print(f"  {C.CYAN}Scanning git history...{C.RESET}")
                    git_findings = scanner.scan_git_history(target)
                    all_findings.extend(git_findings)
                    if git_findings:
                        print(f"    {C.YELLOW}Found {len(git_findings)} secret(s) in git history{C.RESET}")
            
            secrets_elapsed = time.time() - secrets_start
            secrets_count = len([f for f in all_findings if f.module == 'Secrets'])
            print(f"  {C.GREEN}Secrets scan completed in {secrets_elapsed:.2f}s - {secrets_count} finding(s) in {total_files} file(s){C.RESET}\n")
        except Exception as e:
            print(f"{C.RED}Error in Secrets scan: {e}{C.RESET}")
    
    # SCA
    if 'SCA' in modules_to_run:
        try:
            section("SCA Scan", C.CYAN)
            print(f"{C.YELLOW}Scanning dependency manifests for known vulnerabilities...{C.RESET}")
            scanner = SCAScanner()
            sca_start = time.time()
            
            for target in path_targets:
                print(f"  {C.CYAN}Scanning {target} for dependency files...{C.RESET}")
                findings = scanner.scan_path(target)
                all_findings.extend(findings)
                if findings:
                    print(f"    {C.YELLOW}Found {len(findings)} vulnerable dependency(ies){C.RESET}")
            
            sca_elapsed = time.time() - sca_start
            sca_count = len([f for f in all_findings if f.module == 'SCA'])
            print(f"  {C.GREEN}SCA scan completed in {sca_elapsed:.2f}s - {sca_count} CVE(s) discovered{C.RESET}\n")
        except Exception as e:
            print(f"{C.RED}Error in SCA scan: {e}{C.RESET}")
    
    # DAST
    if 'DAST' in modules_to_run:
        try:
            section("DAST Scan", C.CYAN)
            print(f"{C.YELLOW}WARNING: Only scan systems you own or have explicit written permission to test.{C.RESET}")
            print(f"{C.YELLOW}Initiating web application security scan...{C.RESET}")
            engine = DASTEngine()
            dast_start = time.time()
            
            for url in url_targets:
                print(f"  {C.CYAN}Scanning {url}...{C.RESET}")
                print(f"    Crawling up to {timing_info['max_pages']} page(s)...")
                findings = engine.scan(url, active=not args.passive, verbose=args.verbosity >= 2,
                                      max_pages=timing_info['max_pages'])
                all_findings.extend(findings)
                dast_count = len([f for f in findings if f.module == 'DAST'])
                print(f"    {C.GREEN}Discovered {dast_count} vulnerability(ies){C.RESET}")
            
            dast_elapsed = time.time() - dast_start
            total_dast = len([f for f in all_findings if f.module == 'DAST'])
            print(f"  {C.GREEN}DAST scan completed in {dast_elapsed:.2f}s - {total_dast} finding(s) total{C.RESET}\n")
        except Exception as e:
            print(f"{C.RED}Error in DAST scan: {e}{C.RESET}")
    
    # Nuclei
    if 'Nuclei' in modules_to_run:
        try:
            section("Nuclei Scan", C.CYAN)
            print(f"{C.YELLOW}WARNING: Only scan systems you own or have explicit written permission to test.{C.RESET}")
            print(f"{C.YELLOW}Running template-based vulnerability detection...{C.RESET}")
            engine = NucleiEngine()
            
            # Determine tags filter
            tags_filter = None
            if args.script:
                tags_filter = SCRIPT_MAP.get(args.script, [])
                print(f"  {C.CYAN}Using script category: {args.script}{C.RESET}")
            elif args.script_args:
                tags_filter = [tag.strip() for tag in args.script_args.split(',')]
                print(f"  {C.CYAN}Using tags: {', '.join(tags_filter)}{C.RESET}")
            else:
                print(f"  {C.CYAN}Running all templates{C.RESET}")
            
            nuclei_start = time.time()
            for url in url_targets:
                print(f"  {C.CYAN}Scanning {url} with templates...{C.RESET}")
                findings = engine.scan(url, tags_filter=tags_filter, verbose=args.verbosity >= 2)
                all_findings.extend(findings)
                nuclei_count = len([f for f in findings if f.module == 'Nuclei'])
                print(f"    {C.GREEN}Discovered {nuclei_count} issue(s){C.RESET}")
            
            nuclei_elapsed = time.time() - nuclei_start
            total_nuclei = len([f for f in all_findings if f.module == 'Nuclei'])
            print(f"  {C.GREEN}Nuclei scan completed in {nuclei_elapsed:.2f}s - {total_nuclei} finding(s) total{C.RESET}\n")
        except Exception as e:
            print(f"{C.RED}Error in Nuclei scan: {e}{C.RESET}")
    
    elapsed = time.time() - start_time
    
    print(f"{C.CYAN}Post-scan processing...{C.RESET}")
    
    # Deduplicate
    print(f"  Deduplicating findings...")
    before_dedup = len(all_findings)
    all_findings = deduplicate(all_findings)
    after_dedup = len(all_findings)
    if before_dedup != after_dedup:
        print(f"  {C.YELLOW}Removed {before_dedup - after_dedup} duplicate finding(s){C.RESET}")
    
    # Filter by min-severity
    sev_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    min_sev_idx = sev_order.index(args.min_severity)
    filtered_findings = [f for f in all_findings if sev_order.index(f.severity) <= min_sev_idx]
    
    if len(filtered_findings) < len(all_findings):
        print(f"  {C.YELLOW}Filtered to {len(filtered_findings)} finding(s) (min-severity: {args.min_severity}){C.RESET}")
    
    # Sort by severity
    filtered_findings.sort(key=lambda f: sev_order.index(f.severity))
    
    print(f"{C.GREEN}Scan completed in {elapsed:.2f}s{C.RESET}\n")
    
    # Print findings grouped by module
    if filtered_findings:
        for module in ['SAST', 'Secrets', 'SCA', 'DAST', 'Nuclei']:
            module_findings = [f for f in filtered_findings if f.module == module]
            if module_findings:
                section(f"{module} Findings", C.CYAN)
                for idx, finding in enumerate(module_findings, 1):
                    print_finding(finding, idx, show_taint_paths=args.show_taint_paths)
    
    # Print summary
    print_summary(filtered_findings, modules_to_run, elapsed)
    
    # Generate reports
    scan_meta = {
        'modules_run': modules_to_run,
        'elapsed_time': elapsed,
        'timing': timing_info['label']
    }
    
    if args.output_html:
        generate_report(filtered_findings, args.output_html, 'html', 
                       ' '.join(args.targets), scan_meta)
        print(f"\n{C.GREEN}HTML report saved to {args.output_html}{C.RESET}")
    
    if args.output_json:
        generate_report(filtered_findings, args.output_json, 'json',
                       ' '.join(args.targets), scan_meta)
        print(f"{C.GREEN}JSON report saved to {args.output_json}{C.RESET}")
    
    if args.output_sarif:
        generate_report(filtered_findings, args.output_sarif, 'sarif',
                       ' '.join(args.targets), scan_meta)
        print(f"{C.GREEN}SARIF report saved to {args.output_sarif}{C.RESET}")
    
    if args.output_markdown:
        generate_report(filtered_findings, args.output_markdown, 'markdown',
                       ' '.join(args.targets), scan_meta)
        print(f"{C.GREEN}Markdown report saved to {args.output_markdown}{C.RESET}")
    
    if args.output_all:
        base = args.output_all
        generate_report(filtered_findings, f"{base}.html", 'html',
                       ' '.join(args.targets), scan_meta)
        generate_report(filtered_findings, f"{base}.json", 'json',
                       ' '.join(args.targets), scan_meta)
        generate_report(filtered_findings, f"{base}.sarif", 'sarif',
                       ' '.join(args.targets), scan_meta)
        print(f"\n{C.GREEN}Reports saved: {base}.html, {base}.json, {base}.sarif{C.RESET}")
    
    # Check --fail-on
    if args.fail_on:
        fail_sev_idx = sev_order.index(args.fail_on)
        critical_findings = [f for f in filtered_findings if sev_order.index(f.severity) <= fail_sev_idx]
        if critical_findings:
            sys.exit(1)
    
    sys.exit(0)


if __name__ == '__main__':
    main()
