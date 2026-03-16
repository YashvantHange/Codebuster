"""Dynamic Application Security Testing (DAST) scanner."""

import re
import ssl
import socket
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from collections import deque
from typing import List, Dict, Optional, Tuple, Set, Any
from urllib.error import HTTPError, URLError
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import json

try:
    from codebuster.cb_core import Finding, C
except ImportError:
    from cb_core import Finding, C

try:
    import yaml  # type: ignore
    HAS_YAML = True
except Exception:
    HAS_YAML = False

try:
    from codebuster.cb_dast_rate import RateLimiter, AuthManager
except ImportError:
    try:
        from cb_dast_rate import RateLimiter, AuthManager
    except ImportError:
        RateLimiter = None
        AuthManager = None

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from lxml import etree
    from bs4 import BeautifulSoup
    HAS_LXML = True
except ImportError:
    HAS_LXML = False

try:
    import aiohttp
    import asyncio
    HAS_ASYNC = True
except ImportError:
    HAS_ASYNC = False

# Module counter
_DAST_COUNTER = 0


def _next_id() -> str:
    """Generate next DAST finding ID."""
    global _DAST_COUNTER
    _DAST_COUNTER += 1
    return f"DAST-{_DAST_COUNTER:04d}"


def make_request(url: str, method: str = 'GET', data: Optional[Dict] = None,
                  headers: Optional[Dict] = None, follow_redirects: bool = True,
                  timeout: int = 10, rate_limiter: Optional[Any] = None,
                  auth_manager: Optional[Any] = None, proxy: Optional[str] = None,
                  user_agent: Optional[str] = None) -> Tuple[int, Dict[str, str], str, str]:
    """Make HTTP request using requests or urllib."""
    
    # Apply rate limiting
    if rate_limiter:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc
            rate_limiter.wait_if_needed(domain)
        except Exception:
            pass
    
    # Get auth headers
    auth_headers = {}
    if auth_manager:
        try:
            auth_headers = auth_manager.get_headers()
        except Exception:
            pass
    
    # Merge headers
    if HAS_REQUESTS:
        try:
            req_headers = headers.copy() if headers else {}
            req_headers.update(auth_headers)
            
            # Set user-agent
            if user_agent:
                req_headers['User-Agent'] = user_agent
            
            # Prepare proxy
            proxies = None
            if proxy:
                proxies = {
                    'http': proxy,
                    'https': proxy,
                }
            
            if method == 'GET':
                resp = requests.get(url, headers=req_headers, allow_redirects=follow_redirects,
                                   timeout=timeout, verify=False, proxies=proxies)
            elif method == 'POST':
                # Handle both dict and string data
                if isinstance(data, dict):
                    post_data = data
                elif isinstance(data, str):
                    post_data = data
                else:
                    post_data = data
                resp = requests.post(url, data=post_data, headers=req_headers,
                                    allow_redirects=follow_redirects, timeout=timeout, 
                                    verify=False, proxies=proxies)
            else:
                resp = requests.request(method, url, data=data, headers=req_headers,
                                       allow_redirects=follow_redirects, timeout=timeout, 
                                       verify=False, proxies=proxies)
            return resp.status_code, dict(resp.headers), resp.text, resp.url
        except Exception:
            pass
    
    # Fallback to urllib
    try:
        # Prepare data
        if data:
            if isinstance(data, dict):
                post_data = urllib.parse.urlencode(data).encode()
            elif isinstance(data, str):
                post_data = data.encode()
            else:
                post_data = data
        else:
            post_data = None
        
        # Merge headers
        req_headers = headers.copy() if headers else {}
        req_headers.update(auth_headers)
        
        # Set user-agent
        if user_agent:
            req_headers['User-Agent'] = user_agent
        
        req = urllib.request.Request(url, data=post_data, headers=req_headers)
        req.get_method = lambda: method
        
        # Handle proxy for urllib
        if proxy:
            # urllib proxy support
            parsed_proxy = urllib.parse.urlparse(proxy)
            if parsed_proxy.scheme in ['http', 'https']:
                proxy_handler = urllib.request.ProxyHandler({
                    'http': proxy,
                    'https': proxy,
                })
                opener = urllib.request.build_opener(proxy_handler)
                urllib.request.install_opener(opener)
        
        # Disable SSL verification
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as response:
            body = response.read().decode('utf-8', errors='ignore')
            headers_dict = dict(response.headers)
            return response.getcode(), headers_dict, body, response.url
    except Exception as e:
        return 0, {}, str(e), url


class LinkFormParser(HTMLParser):
    """Parser to extract links and forms from HTML."""
    
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self.current_form = None
        self.current_inputs = []
    
    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        
        if tag == 'a' and 'href' in attrs_dict:
            self.links.append(attrs_dict['href'])
        
        elif tag == 'form':
            self.current_form = {
                'action': attrs_dict.get('action', ''),
                'method': attrs_dict.get('method', 'GET').upper(),
                'inputs': []
            }
        
        elif tag == 'input' and self.current_form:
            input_name = attrs_dict.get('name', '')
            input_type = attrs_dict.get('type', 'text')
            self.current_form['inputs'].append({'name': input_name, 'type': input_type})
            
            # Check for CSRF token
            if 'csrf' in input_name.lower() or 'token' in input_name.lower():
                self.current_form['csrf_field'] = input_name
    
    def handle_endtag(self, tag):
        if tag == 'form' and self.current_form:
            self.forms.append(self.current_form)
            self.current_form = None


class WebCrawler:
    """Web crawler for discovering pages and forms."""
    
    def __init__(self, base_url: str, max_pages: int = 50, rate_limiter: Optional[Any] = None,
                 auth_manager: Optional[Any] = None, proxy: Optional[str] = None,
                 user_agent: Optional[str] = None):
        self.base_url = base_url
        self.max_pages = max_pages
        self.visited = set()
        self.pages = []
        self.forms = []
        self.base_domain = urllib.parse.urlparse(base_url).netloc
        self.rate_limiter = rate_limiter
        self.auth_manager = auth_manager
        self.proxy = proxy
        self.user_agent = user_agent
    
    def crawl(self) -> List[Tuple[str, int, Dict, str]]:
        """Crawl website using BFS."""
        queue = deque([self.base_url])
        self.visited.add(self.base_url)
        
        while queue and len(self.visited) < self.max_pages:
            url = queue.popleft()
            
            try:
                status, headers, body, final_url = make_request(
                    url, timeout=8, rate_limiter=self.rate_limiter,
                    auth_manager=self.auth_manager, proxy=self.proxy,
                    user_agent=self.user_agent
                )
                
                if status == 200:
                    self.pages.append((final_url, status, headers, body))
                    
                    # Parse HTML
                    parser = LinkFormParser()
                    parser.feed(body)
                    
                    # Collect forms
                    for form in parser.forms:
                        form['url'] = final_url
                        self.forms.append(form)
                    
                    # Follow links
                    for link in parser.links:
                        full_url = urllib.parse.urljoin(final_url, link)
                        parsed = urllib.parse.urlparse(full_url)
                        
                        # Only follow same-domain links
                        if parsed.netloc == self.base_domain and full_url not in self.visited:
                            self.visited.add(full_url)
                            queue.append(full_url)
            except Exception:
                continue
        
        return self.pages


def _load_dast_yaml(name: str) -> Optional[Dict[str, Any]]:
    """Load a DAST YAML definition from rules/dast/<name>.yaml if present."""
    # Look relative to current working directory (developer / local use)
    rules_path = Path.cwd() / "rules" / "dast" / f"{name}.yaml"
    if rules_path.exists() and HAS_YAML:
        try:
            return yaml.safe_load(rules_path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


class PassiveScanner:
    """Passive security scanner."""
    
    def scan(self, url: str, status: int, headers: Dict[str, str], body: str) -> List[Finding]:
        """Perform passive security checks."""
        findings = []
        
        # Load passive header checks from YAML if available
        yaml_data = _load_dast_yaml("passive")
        header_rules: List[Dict[str, Any]] = []
        if yaml_data and isinstance(yaml_data.get("passive_checks"), list):
            header_rules = yaml_data["passive_checks"]
        
        if header_rules:
            for rule in header_rules:
                match = rule.get("match", {})
                if match.get("type") == "header_missing":
                    header_name = match.get("header")
                    if header_name and header_name not in headers:
                        finding = Finding(
                            id=_next_id(),
                            severity=rule.get("sev", "LOW"),
                            title=rule.get("title", f"Missing {header_name} header"),
                            module='DAST',
                            rule_id=rule.get("id", "PASS-HDR"),
                            cwe=rule.get("cwe", "CWE-693"),
                            owasp=rule.get("owasp", "A05:2021-Security Misconfiguration"),
                            url=url,
                            description=rule.get("desc", ""),
                            remediation=rule.get("fix", f"Add {header_name} header to HTTP responses."),
                            tags=['headers', 'misconfiguration']
                        )
                        findings.append(finding)
        else:
            # Fallback to built-in headers if YAML not present
            security_headers = {
                'Strict-Transport-Security': ('HIGH', 'Missing HSTS header allows protocol downgrade attacks.'),
                'Content-Security-Policy': ('MEDIUM', 'Missing CSP header allows XSS attacks.'),
                'X-Frame-Options': ('MEDIUM', 'Missing X-Frame-Options allows clickjacking attacks.'),
                'X-Content-Type-Options': ('LOW', 'Missing X-Content-Type-Options allows MIME sniffing.'),
                'Referrer-Policy': ('LOW', 'Missing Referrer-Policy may leak referrer information.'),
                'Permissions-Policy': ('LOW', 'Missing Permissions-Policy may allow unwanted features.'),
            }
            
            for header, (severity, desc) in security_headers.items():
                if header not in headers:
                    finding = Finding(
                        id=_next_id(),
                        severity=severity,
                        title=f'Missing {header} header',
                        module='DAST',
                        rule_id='PASS001',
                        cwe='CWE-693',
                        owasp='A05:2021-Security Misconfiguration',
                        url=url,
                        description=desc,
                        remediation=f'Add {header} header to HTTP responses.',
                        tags=['headers', 'misconfiguration']
                    )
                    findings.append(finding)
        
        # Check cookies
        set_cookie = headers.get('Set-Cookie', '')
        if set_cookie:
            if 'HttpOnly' not in set_cookie:
                finding = Finding(
                    id=_next_id(),
                    severity='MEDIUM',
                    title='Cookie without HttpOnly flag',
                    module='DAST',
                    rule_id='PASS002',
                    cwe='CWE-1004',
                    owasp='A02:2021-Cryptographic Failures',
                    url=url,
                    description='Cookie without HttpOnly flag is accessible to JavaScript, allowing XSS attacks.',
                    remediation='Add HttpOnly flag to Set-Cookie header.',
                    tags=['cookies', 'xss']
                )
                findings.append(finding)
            
            if url.startswith('https://') and 'Secure' not in set_cookie:
                finding = Finding(
                    id=_next_id(),
                    severity='MEDIUM',
                    title='Cookie without Secure flag on HTTPS',
                    module='DAST',
                    rule_id='PASS003',
                    cwe='CWE-614',
                    owasp='A02:2021-Cryptographic Failures',
                    url=url,
                    description='Cookie without Secure flag can be sent over HTTP.',
                    remediation='Add Secure flag to Set-Cookie header.',
                    tags=['cookies', 'https']
                )
                findings.append(finding)
            
            if 'SameSite' not in set_cookie:
                finding = Finding(
                    id=_next_id(),
                    severity='LOW',
                    title='Cookie without SameSite attribute',
                    module='DAST',
                    rule_id='PASS004',
                    cwe='CWE-352',
                    owasp='A01:2021-Broken Access Control',
                    url=url,
                    description='Cookie without SameSite attribute is vulnerable to CSRF attacks.',
                    remediation='Add SameSite=Strict or SameSite=Lax to Set-Cookie header.',
                    tags=['cookies', 'csrf']
                )
                findings.append(finding)
        
        # Check Server header
        server = headers.get('Server', '')
        if server and re.search(r'\d+\.\d+', server):
            finding = Finding(
                id=_next_id(),
                severity='LOW',
                title='Server header exposes version',
                module='DAST',
                rule_id='PASS005',
                cwe='CWE-200',
                owasp='A05:2021-Security Misconfiguration',
                url=url,
                description=f'Server header exposes version information: {server}',
                remediation='Remove or obfuscate version information from Server header.',
                tags=['headers', 'information-disclosure']
            )
            findings.append(finding)
        
        # Check X-Powered-By
        if 'X-Powered-By' in headers:
            finding = Finding(
                id=_next_id(),
                severity='LOW',
                title='X-Powered-By header exposes technology',
                module='DAST',
                rule_id='PASS006',
                cwe='CWE-200',
                url=url,
                description='X-Powered-By header exposes technology stack.',
                remediation='Remove X-Powered-By header.',
                tags=['headers', 'information-disclosure']
            )
            findings.append(finding)
        
        # Check CORS
        cors_origin = headers.get('Access-Control-Allow-Origin', '')
        if cors_origin == '*':
            cors_creds = headers.get('Access-Control-Allow-Credentials', '')
            if cors_creds.lower() == 'true':
                finding = Finding(
                    id=_next_id(),
                    severity='HIGH',
                    title='CORS allows all origins with credentials',
                    module='DAST',
                    rule_id='PASS007',
                    cwe='CWE-942',
                    owasp='A05:2021-Security Misconfiguration',
                    url=url,
                    description='CORS allows all origins (*) with credentials enabled, allowing any site to access authenticated resources.',
                    remediation='Restrict Access-Control-Allow-Origin to specific domains.',
                    tags=['cors', 'misconfiguration']
                )
                findings.append(finding)
        
        # Check for clickjacking
        x_frame = headers.get('X-Frame-Options', '')
        csp = headers.get('Content-Security-Policy', '')
        if not x_frame and 'frame-ancestors' not in csp:
            finding = Finding(
                id=_next_id(),
                severity='MEDIUM',
                title='Clickjacking vulnerability',
                module='DAST',
                rule_id='PASS008',
                cwe='CWE-1021',
                owasp='A05:2021-Security Misconfiguration',
                url=url,
                description='Missing X-Frame-Options and frame-ancestors CSP directive allows clickjacking attacks.',
                remediation='Add X-Frame-Options: DENY or Content-Security-Policy: frame-ancestors \'none\'.',
                tags=['clickjacking', 'xss']
            )
            findings.append(finding)
        
        # Check for stack traces
        error_indicators = ['stack trace', 'exception', 'error at', 'traceback', 'fatal error']
        if any(indicator in body.lower() for indicator in error_indicators):
            finding = Finding(
                id=_next_id(),
                severity='MEDIUM',
                title='Stack trace or error message exposed',
                module='DAST',
                rule_id='PASS009',
                cwe='CWE-209',
                owasp='A01:2021-Broken Access Control',
                url=url,
                description='Stack trace or error message exposed in response body may reveal sensitive information.',
                remediation='Configure error handling to show generic error messages to users.',
                tags=['information-disclosure', 'error-handling']
            )
            findings.append(finding)
        
        return findings


class ActiveScanner:
    """Active security scanner with SQL injection, XSS, etc."""
    
    def __init__(self, base_domain: str, rate_limiter: Optional[Any] = None,
                 auth_manager: Optional[Any] = None, proxy: Optional[str] = None,
                 user_agent: Optional[str] = None):
        self.base_domain = base_domain
        self.rate_limiter = rate_limiter
        self.auth_manager = auth_manager
        self.proxy = proxy
        self.user_agent = user_agent
        
        # Load active scan payloads from YAML if available
        yaml_data = _load_dast_yaml("active")
        
        # SQL Injection payloads
        default_sqli_payloads = [
            "'",
            "''",
            "' OR 1=1--",
            "' OR '1'='1",
            '" OR "1"="1',
            "' UNION SELECT NULL--",
            "' UNION SELECT 1,2,3--",
            "' UNION SELECT NULL,NULL,NULL--",
            "1 AND SLEEP(3)--",
            "'; WAITFOR DELAY '0:0:3'--",
            "' OR SLEEP(3)--",
            "'; SELECT pg_sleep(3)--",
            "1' AND '1'='1",
            "1' AND '1'='2",
            "admin'--",
            "admin'/*",
            "' OR 1=1#",
            "' OR 1=1/*",
            "'; DROP TABLE users--",
            "'; UPDATE users SET password='hacked'--",
        ]
        self.sqli_payloads = default_sqli_payloads
        self.sqli_errors = [
            'you have an error in your sql syntax',
            'warning: mysql',
            'ora-',
            'microsoft oledb',
            'pg_query()',
            'sqlite_',
            'pdoexception',
            'sqlexception',
            'unclosed quotation mark',
            'sql syntax',
            'mysql_fetch',
            'postgresql',
            'oracle',
        ]
        
        # XSS payloads
        self.xss_payloads = [
            '<script>alert("CB_XSS_TEST_7x9z")</script>',
            '"><script>alert("CB_XSS_TEST_7x9z")</script>',
            '<img src=x onerror=alert("CB_XSS_TEST_7x9z")>',
            '<svg onload=alert("CB_XSS_TEST_7x9z")>',
            '<body onload=alert("CB_XSS_TEST_7x9z")>',
            '<ScRiPt>alert("CB_XSS_TEST_7x9z")</ScRiPt>',
            '%3Cscript%3Ealert("CB_XSS_TEST_7x9z")%3C/script%3E',
            '<img src=x onerror="&#97;lert(\'CB_XSS_TEST_7x9z\')">',
            '<svg><script>alert("CB_XSS_TEST_7x9z")</script></svg>',
            'javascript:alert("CB_XSS_TEST_7x9z")',
        ]
        
        # LFI payloads
        self.lfi_payloads = [
            '../../../etc/passwd',
            '....//....//etc/passwd',
            '..%2f..%2f..%2fetc%2fpasswd',
            '%2e%2e%2f',
            'php://filter/convert.base64-encode/resource=/etc/passwd',
        ]
        
        # Open redirect test params
        self.redirect_params = ['redirect', 'redirect_to', 'return', 'next', 'url', 'dest', 'destination']
        self.redirect_payloads = ['https://evil.codebuster-test.com', '//evil.codebuster-test.com']
        
        if yaml_data:
            sqli_cfg = yaml_data.get("sqli", {})
            if isinstance(sqli_cfg.get("payloads"), list) and sqli_cfg["payloads"]:
                self.sqli_payloads = sqli_cfg["payloads"]
            if isinstance(sqli_cfg.get("errors"), list) and sqli_cfg["errors"]:
                self.sqli_errors = sqli_cfg["errors"]
            
            xss_cfg = yaml_data.get("xss", {})
            if isinstance(xss_cfg.get("payloads"), list) and xss_cfg["payloads"]:
                self.xss_payloads = xss_cfg["payloads"]
            
            lfi_cfg = yaml_data.get("lfi", {})
            if isinstance(lfi_cfg.get("payloads"), list) and lfi_cfg["payloads"]:
                self.lfi_payloads = lfi_cfg["payloads"]
            
            redir_cfg = yaml_data.get("redirect", {})
            if isinstance(redir_cfg.get("params"), list) and redir_cfg["params"]:
                self.redirect_params = redir_cfg["params"]
            if isinstance(redir_cfg.get("payloads"), list) and redir_cfg["payloads"]:
                self.redirect_payloads = redir_cfg["payloads"]
    
    def scan_sql_injection(self, url: str, params: Dict[str, str]) -> List[Finding]:
        """Test for SQL injection vulnerabilities."""
        findings = []
        
        for param_name, param_value in params.items():
            for payload in self.sqli_payloads[:10]:  # Test first 10 payloads
                try:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    if '?' in url:
                        test_url = url + '&' + urllib.parse.urlencode(test_params)
                    else:
                        test_url = url + '?' + urllib.parse.urlencode(test_params)
                    
                    status, headers, body, final_url = make_request(
                        test_url, timeout=5, rate_limiter=self.rate_limiter,
                        auth_manager=self.auth_manager, proxy=self.proxy,
                        user_agent=self.user_agent
                    )
                    
                    # Check for SQL errors
                    for error in self.sqli_errors:
                        if error.lower() in body.lower():
                            finding = Finding(
                                id=_next_id(),
                                severity='HIGH',
                                title=f'SQL Injection vulnerability in parameter {param_name}',
                                module='DAST',
                                rule_id='ACT001',
                                cwe='CWE-89',
                                owasp='A03:2021-Injection',
                                url=final_url,
                                description=f'SQL injection detected via error-based technique. Parameter: {param_name}',
                                remediation='Use parameterized queries or prepared statements.',
                                tags=['sqli', 'injection'],
                                extra={'parameter': param_name, 'payload': payload}
                            )
                            findings.append(finding)
                            break
                except Exception:
                    continue
        
        return findings
    
    def scan_xss(self, url: str, params: Dict[str, str]) -> List[Finding]:
        """Test for XSS vulnerabilities."""
        findings = []
        marker = 'CB_XSS_TEST_7x9z'
        
        for param_name, param_value in params.items():
            for payload in self.xss_payloads[:5]:  # Test first 5 payloads
                try:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    if '?' in url:
                        test_url = url + '&' + urllib.parse.urlencode(test_params)
                    else:
                        test_url = url + '?' + urllib.parse.urlencode(test_params)
                    
                    status, headers, body, final_url = make_request(
                        test_url, timeout=5, rate_limiter=self.rate_limiter,
                        auth_manager=self.auth_manager, proxy=self.proxy,
                        user_agent=self.user_agent
                    )
                    
                    # Check if marker appears in response
                    if marker in body:
                        finding = Finding(
                            id=_next_id(),
                            severity='HIGH',
                            title=f'XSS vulnerability in parameter {param_name}',
                            module='DAST',
                            rule_id='ACT002',
                            cwe='CWE-79',
                            owasp='A03:2021-Injection',
                            url=final_url,
                            description=f'Cross-site scripting (XSS) detected. Parameter: {param_name}',
                            remediation='Properly escape user input before outputting to HTML.',
                            tags=['xss', 'injection'],
                            extra={'parameter': param_name, 'payload': payload}
                        )
                        findings.append(finding)
                        break
                except Exception:
                    continue
        
        return findings
    
    def scan_lfi(self, url: str, params: Dict[str, str]) -> List[Finding]:
        """Test for Local File Inclusion vulnerabilities."""
        findings = []
        
        for param_name, param_value in params.items():
            for payload in self.lfi_payloads:
                try:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    if '?' in url:
                        test_url = url + '&' + urllib.parse.urlencode(test_params)
                    else:
                        test_url = url + '?' + urllib.parse.urlencode(test_params)
                    
                    status, headers, body, final_url = make_request(
                        test_url, timeout=5, rate_limiter=self.rate_limiter,
                        auth_manager=self.auth_manager, proxy=self.proxy,
                        user_agent=self.user_agent
                    )
                    
                    # Check for file content indicators
                    if 'root:x:' in body or 'daemon:x:' in body or '[extensions]' in body:
                        finding = Finding(
                            id=_next_id(),
                            severity='HIGH',
                            title=f'Local File Inclusion vulnerability in parameter {param_name}',
                            module='DAST',
                            rule_id='ACT003',
                            cwe='CWE-22',
                            owasp='A01:2021-Broken Access Control',
                            url=final_url,
                            description=f'Local file inclusion detected. Parameter: {param_name}',
                            remediation='Validate and sanitize file paths, use whitelist of allowed files.',
                            tags=['lfi', 'file-inclusion'],
                            extra={'parameter': param_name, 'payload': payload}
                        )
                        findings.append(finding)
                        break
                except Exception:
                    continue
        
        return findings
    
    def scan_open_redirect(self, url: str, params: Dict[str, str]) -> List[Finding]:
        """Test for open redirect vulnerabilities."""
        findings = []
        
        for param_name in self.redirect_params:
            if param_name in params:
                for payload in self.redirect_payloads:
                    try:
                        test_params = params.copy()
                        test_params[param_name] = payload
                        
                        if '?' in url:
                            test_url = url + '&' + urllib.parse.urlencode(test_params)
                        else:
                            test_url = url + '?' + urllib.parse.urlencode(test_params)
                        
                        status, headers, body, final_url = make_request(
                            test_url, timeout=5, follow_redirects=False,
                            rate_limiter=self.rate_limiter,
                            auth_manager=self.auth_manager, proxy=self.proxy,
                            user_agent=self.user_agent
                        )
                        
                        # Check for redirect
                        if status in [301, 302, 303, 307, 308]:
                            location = headers.get('Location', '')
                            if payload in location or 'evil.codebuster-test.com' in location:
                                finding = Finding(
                                    id=_next_id(),
                                    severity='MEDIUM',
                                    title=f'Open redirect vulnerability in parameter {param_name}',
                                    module='DAST',
                                    rule_id='ACT004',
                                    cwe='CWE-601',
                                    owasp='A01:2021-Broken Access Control',
                                    url=final_url,
                                    description=f'Open redirect detected. Parameter: {param_name}',
                                    remediation='Validate redirect URLs against whitelist of allowed domains.',
                                    tags=['redirect', 'open-redirect'],
                                    extra={'parameter': param_name, 'payload': payload}
                                )
                                findings.append(finding)
                                break
                    except Exception:
                        continue
        
        return findings
    
    def scan_csrf(self, forms: List[Dict]) -> List[Finding]:
        """Detect CSRF vulnerabilities."""
        findings = []
        
        for form in forms:
            if form.get('method', 'GET') == 'POST':
                inputs = form.get('inputs', [])
                csrf_fields = ['csrf', 'csrftoken', 'csrf_token', '_token', 'authenticity_token', '__requestverificationtoken']
                
                has_csrf = any(field.get('name', '').lower() in csrf_fields for field in inputs)
                
                if not has_csrf:
                    finding = Finding(
                        id=_next_id(),
                        severity='MEDIUM',
                        title='CSRF protection missing',
                        module='DAST',
                        rule_id='ACT005',
                        cwe='CWE-352',
                        owasp='A01:2021-Broken Access Control',
                        url=form.get('url', ''),
                        description=f'POST form at {form.get("url", "")} lacks CSRF protection.',
                        remediation='Add CSRF token to form and validate it on the server.',
                        tags=['csrf', 'authentication']
                    )
                    findings.append(finding)
        
        return findings


class NiktoScanner:
    """Nikto-style path scanner."""
    
    def __init__(self):
        # Load dangerous paths from YAML if available
        yaml_data = _load_dast_yaml("nikto_paths")
        self.dangerous_paths = []
        if yaml_data and isinstance(yaml_data.get("paths"), list):
            for entry in yaml_data["paths"]:
                path = entry.get("path")
                sev = entry.get("sev", "MEDIUM")
                title = entry.get("title", f"Dangerous path exposed: {path}")
                desc = entry.get("desc", "")
                cwe = entry.get("cwe", "CWE-200")
                owasp = entry.get("owasp", "A05:2021-Security Misconfiguration")
                if path:
                    self.dangerous_paths.append((path, sev, title, desc, cwe, owasp))
        else:
            # Fallback to built-in list if YAML not present
            self.dangerous_paths = [
                ('/.env', 'HIGH', 'Dangerous path exposed: /.env', 'Environment file exposed', 'CWE-538', 'A05:2021-Security Misconfiguration'),
                ('/.env.local', 'HIGH', 'Dangerous path exposed: /.env.local', 'Local environment file exposed', 'CWE-538', 'A05:2021-Security Misconfiguration'),
                ('/.env.production', 'CRITICAL', 'Dangerous path exposed: /.env.production', 'Production environment file exposed', 'CWE-538', 'A05:2021-Security Misconfiguration'),
            ]
    
    def scan(self, base_url: str) -> List[Finding]:
        """Scan dangerous paths."""
        findings = []
        
        for path, severity, title, desc, cwe, owasp in self.dangerous_paths:
            try:
                test_url = urllib.parse.urljoin(base_url, path)
                status, headers, body, final_url = make_request(test_url, timeout=5)
                
                if status == 200:
                    # Check for sensitive content indicators
                    sensitive_indicators = ['password', 'secret', 'key', 'token', 'database', 'db_']
                    if any(indicator in body.lower() for indicator in sensitive_indicators) or len(body) < 10000:
                        finding = Finding(
                            id=_next_id(),
                            severity=severity,
                            title=title,
                            module='DAST',
                            rule_id='NIKTO001',
                            cwe=cwe,
                            owasp=owasp,
                            url=final_url,
                            description=desc,
                            remediation=f'Remove or restrict access to {path}.',
                            tags=['exposure', 'misconfiguration']
                        )
                        findings.append(finding)
            except Exception:
                continue
        
        return findings


class SSLScanner:
    """SSL/TLS scanner."""
    
    def scan(self, url: str) -> List[Finding]:
        """Scan SSL/TLS configuration."""
        findings = []
        
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme != 'https':
                return findings
            
            hostname = parsed.netloc.split(':')[0]
            port = parsed.port or 443
            
            # Connect and check TLS version
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    version = ssock.version()
                    
                    if version in ['TLSv1', 'TLSv1.1']:
                        finding = Finding(
                            id=_next_id(),
                            severity='HIGH',
                            title=f'Weak TLS version: {version}',
                            module='DAST',
                            rule_id='SSL001',
                            cwe='CWE-326',
                            owasp='A02:2021-Cryptographic Failures',
                            url=url,
                            description=f'TLS version {version} is deprecated and insecure.',
                            remediation='Upgrade to TLS 1.2 or higher.',
                            tags=['ssl', 'tls', 'crypto']
                        )
                        findings.append(finding)
        except Exception:
            pass
        
        return findings


class DASTEngine:
    """DAST scanning engine."""
    
    def __init__(self, rate_limiter: Optional[Any] = None, auth_manager: Optional[Any] = None,
                 proxy: Optional[str] = None, user_agent: Optional[str] = None):
        self.passive_scanner = PassiveScanner()
        self.nikto_scanner = NiktoScanner()
        self.ssl_scanner = SSLScanner()
        self.rate_limiter = rate_limiter
        self.auth_manager = auth_manager
        self.proxy = proxy
        self.user_agent = user_agent
    
    def scan(self, target_url: str, active: bool = True, verbose: bool = False,
             max_pages: int = 50) -> List[Finding]:
        """Perform DAST scan."""
        findings = []
        
        # Legal warning
        print(f"{C.YELLOW}WARNING: Only scan systems you own or have explicit written permission to test.{C.RESET}")
        
        # Crawl (with rate limiting, auth, proxy)
        crawler = WebCrawler(target_url, max_pages, rate_limiter=self.rate_limiter,
                            auth_manager=self.auth_manager, proxy=self.proxy,
                            user_agent=self.user_agent)
        pages = crawler.crawl()
        
        # Passive scan all pages
        for url, status, headers, body in pages:
            passive_findings = self.passive_scanner.scan(url, status, headers, body)
            findings.extend(passive_findings)
        
        # Nikto path scanning
        nikto_findings = self.nikto_scanner.scan(target_url)
        findings.extend(nikto_findings)
        
        # SSL scanning
        ssl_findings = self.ssl_scanner.scan(target_url)
        findings.extend(ssl_findings)
        
        # Active scanning
        if active:
            active_scanner = ActiveScanner(urllib.parse.urlparse(target_url).netloc)
            
            # Extract parameters from forms
            for form in crawler.forms:
                form_url = form.get('url', target_url)
                form_params = {inp['name']: 'test' for inp in form.get('inputs', []) if inp['name']}
                
                # SQL injection
                sqli_findings = active_scanner.scan_sql_injection(form_url, form_params)
                findings.extend(sqli_findings)
                
                # XSS
                xss_findings = active_scanner.scan_xss(form_url, form_params)
                findings.extend(xss_findings)
                
                # LFI
                lfi_findings = active_scanner.scan_lfi(form_url, form_params)
                findings.extend(lfi_findings)
                
                # Open redirect
                redirect_findings = active_scanner.scan_open_redirect(form_url, form_params)
                findings.extend(redirect_findings)
            
            # CSRF detection
            csrf_findings = active_scanner.scan_csrf(crawler.forms)
            findings.extend(csrf_findings)
        
        return findings
