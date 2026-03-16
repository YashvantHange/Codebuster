"""Rate limiting and request throttling for DAST scans."""

import time
from threading import Lock
from typing import Optional, Dict, Any
from collections import defaultdict


class RateLimiter:
    """Token bucket rate limiter for HTTP requests."""
    
    def __init__(self, rate: float = 10.0, per: float = 1.0):
        """
        Initialize rate limiter.
        
        Args:
            rate: Number of requests allowed
            per: Time period in seconds (default: 1.0 = per second)
        """
        self.rate = rate
        self.per = per
        self.allowance = rate  # Current tokens
        self.last_check = time.time()
        self.lock = Lock()
        # Per-domain rate limiting
        self.domain_allowances: Dict[str, float] = defaultdict(lambda: rate)
        self.domain_last_checks: Dict[str, float] = defaultdict(time.time)
    
    def wait_if_needed(self, domain: Optional[str] = None):
        """Wait if rate limit would be exceeded."""
        if self.rate == 0:
            return
        with self.lock:
            now = time.monotonic()
            
            if domain:
                # Per-domain rate limiting
                elapsed = now - self.domain_last_checks[domain]
                self.domain_allowances[domain] += elapsed * (self.rate / self.per)
                self.domain_allowances[domain] = min(self.domain_allowances[domain], self.rate)
                self.domain_last_checks[domain] = now
                
                if self.domain_allowances[domain] < 1.0:
                    sleep_time = (1.0 - self.domain_allowances[domain]) * (self.per / self.rate)
                    if sleep_time > 0:
                        time.sleep(sleep_time)
                        now = time.monotonic()
                        self.domain_allowances[domain] = 0.0
                        self.domain_last_checks[domain] = now
                else:
                    self.domain_allowances[domain] -= 1.0
            else:
                # Global rate limiting
                elapsed = now - self.last_check
                self.allowance += elapsed * (self.rate / self.per)
                self.allowance = min(self.allowance, self.rate)
                self.last_check = now
                
                if self.allowance < 1.0:
                    sleep_time = (1.0 - self.allowance) * (self.per / self.rate)
                    if sleep_time > 0:
                        time.sleep(sleep_time)
                        now = time.monotonic()
                        self.allowance = 0.0
                        self.last_check = now
                else:
                    self.allowance -= 1.0
    
    def acquire(self):
        """Acquire a token (alias for wait_if_needed for compatibility)."""
        self.wait_if_needed()


class AuthManager:
    """Manages authentication for HTTP requests."""
    
    def __init__(self, auth_config: Optional[Dict[str, Any]] = None):
        """
        Initialize auth manager.
        
        Args:
            auth_config: Dictionary with auth configuration:
                - type: "basic", "bearer", "apikey", "session"
                - username: For basic auth
                - password: For basic auth
                - token: For bearer/apikey
                - header: Header name for API key (default: "X-API-Key")
        """
        self.auth_config = auth_config or {}
        self.auth_type = self.auth_config.get('type', '').lower()
    
    def get_headers(self) -> Dict[str, str]:
        """Get authentication headers."""
        headers = {}
        
        if self.auth_type == 'basic':
            username = self.auth_config.get('username', '')
            password = self.auth_config.get('password', '')
            if username and password:
                import base64
                credentials = base64.b64encode(f"{username}:{password}".encode()).decode()
                headers['Authorization'] = f"Basic {credentials}"
        
        elif self.auth_type == 'bearer':
            token = self.auth_config.get('token', '')
            if token:
                headers['Authorization'] = f"Bearer {token}"
        
        elif self.auth_type == 'apikey':
            token = self.auth_config.get('token', '')
            header_name = self.auth_config.get('header', 'X-API-Key')
            if token:
                headers[header_name] = token
        
        return headers
    
    def get_cookies(self) -> Dict[str, str]:
        """Get authentication cookies (for session-based auth)."""
        cookies = {}
        
        if self.auth_type == 'session':
            # Session cookies would be set here
            # For now, return empty dict
            pass
        
        return cookies
