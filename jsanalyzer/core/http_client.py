"""
HTTP client with rate limiting, retry backoff, and connection pooling.
Prevents getting banned during recon/active testing.
"""

import time
import logging
from typing import Optional, Dict, Any
from dataclasses import dataclass
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:
    try:
        from requests.packages.urllib3.util.retry import Retry
    except ImportError:
        Retry = None

logger = logging.getLogger(__name__)


@dataclass
class RateLimitConfig:
    """Rate limiting configuration per domain."""
    requests_per_second: float = 2.0   # 2 requests/second default
    requests_per_minute: int = 60      # 60 requests/minute default
    burst_size: int = 5                # Allow 5 request burst
    retry_after_429: bool =True         # Honor Retry-After header


class TokenBucket:
    """
    Token bucket algorithm for rate limiting.
    Allows bursts while maintaining average rate.
    """
    
    def __init__(self, rate: float, capacity: int):
        """
        Initialize token bucket.
        
        Args:
            rate: Tokens added per second
            capacity: Maximum tokens (burst size)
        """
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_update = time.time()
    
    def consume(self, tokens: int = 1) -> bool:
        """
        Try to consume tokens.
        
        Args:
            tokens: Number of tokens to consume
            
        Returns:
            True if tokens available, False otherwise
        """
        now = time.time()
        elapsed = now - self.last_update
        
        # Add tokens based on elapsed time
        self.tokens = min(
            self.capacity,
            self.tokens + elapsed * self.rate
        )
        self.last_update = now
        
        # Try to consume
        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        
        return False
    
    def wait_time(self, tokens: int = 1) -> float:
        """Calculate time to wait for tokens to be available."""
        if self.tokens >= tokens:
            return 0.0
        
        needed = tokens - self.tokens
        return needed / self.rate


class RateLimitedHTTPClient:
    """
    HTTP client with per-domain rate limiting and retry backoff.
    
    Features:
    - Token bucket rate limiting per domain
    - Exponential backoff retry
    - Connection pooling
    - Timeout enforcement
    - User-Agent rotation
    - Proxy support
    """
    
    DEFAULT_HEADERS = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip, deflate',
        'DNT': '1',
        'Connection': 'keep-alive',
        'Upgrade-Insecure-Requests': '1'
    }
    
    def __init__(
        self,
        rate_limit_config: Optional[RateLimitConfig] = None,
        timeout: int = 30,
        max_retries: int = 3,
        proxies: Optional[Dict[str, str]] = None
    ):
        """
        Initialize rate-limited HTTP client.
        
        Args:
            rate_limit_config: Rate limiting configuration
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts
            proxies: Proxy configuration
        """
        self.config = rate_limit_config or RateLimitConfig()
        self.timeout = timeout
        self.proxies = proxies
        
        # Per-domain rate limiters (domain -> TokenBucket)
        self.rate_limiters: Dict[str, TokenBucket] = {}
        
        # Create session with retry logic
        self.session = requests.Session()
        
        # Configure retry strategy
        retry_strategy = Retry(
            total=max_retries,
            backoff_factor=2,  # 2s, 4s, 8s delays
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS", "POST"],
            raise_on_status=False
        )
        
        # Mount adapter with retry
        adapter = HTTPAdapter(
            max_retries=retry_strategy,
            pool_connections=10,
            pool_maxsize=20
        )
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        # Set default headers
        self.session.headers.update(self.DEFAULT_HEADERS)
        
        logger.info(
            f"Initialized HTTP client: {self.config.requests_per_second} req/s, "
            f"{max_retries} retries, {timeout}s timeout"
        )
    
    def _get_rate_limiter(self, url: str) -> TokenBucket:
        """Get or create rate limiter for domain."""
        parsed = urlparse(url)
        domain = parsed.netloc
        
        if domain not in self.rate_limiters:
            self.rate_limiters[domain] = TokenBucket(
                rate=self.config.requests_per_second,
                capacity=self.config.burst_size
            )
        
        return self.rate_limiters[domain]
    
    def _wait_for_rate_limit(self, url: str):
        """Wait if rate limit exceeded for domain."""
        limiter = self._get_rate_limiter(url)
        
        if not limiter.consume(1):
            wait_time = limiter.wait_time(1)
            logger.debug(f"Rate limit reached for {urlparse(url).netloc}, waiting {wait_time:.2f}s")
            time.sleep(wait_time)
            limiter.consume(1)
    
    def get(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        allow_redirects: bool = True,
        verify_ssl: bool = True
    ) -> requests.Response:
        """
        Send GET request with rate limiting.
        
        Args:
            url: Target URL
            headers: Additional headers
            params: URL parameters
            allow_redirects: Follow redirects
            verify_ssl: Verify SSL certificates
            
        Returns:
            Response object
            
        Raises:
            requests.RequestException: On request failure
        """
        # Apply rate limiting
        self._wait_for_rate_limit(url)
        
        # Merge headers
        request_headers = self.DEFAULT_HEADERS.copy()
        if headers:
            request_headers.update(headers)
        
        # Send request
        try:
            response = self.session.get(
                url,
                headers=request_headers,
                params=params,
                timeout=self.timeout,
                proxies=self.proxies,
                allow_redirects=allow_redirects,
                verify=verify_ssl
            )
            
            # Handle 429 Too Many Requests
            if response.status_code == 429:
                retry_after = response.headers.get('Retry-After')
                if retry_after and self.config.retry_after_429:
                    wait_time = int(retry_after) if retry_after.isdigit() else 60
                    logger.warning(f"429 Too Many Requests, waiting {wait_time}s")
                    time.sleep(wait_time)
                    # Retry once
                    return self.get(url, headers, params, allow_redirects, verify_ssl)
            
            logger.debug(f"GET {url} -> {response.status_code} ({len(response.content)} bytes)")
            return response
            
        except requests.Timeout:
            logger.warning(f"Request timeout: {url}")
            raise
        except requests.ConnectionError as e:
            logger.warning(f"Connection error: {url} - {e}")
            raise
        except Exception as e:
            logger.error(f"Request failed: {url} - {e}")
            raise
    
    def post(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        verify_ssl: bool = True
    ) -> requests.Response:
        """
        Send POST request with rate limiting.
        
        Args:
            url: Target URL
            data: Form data
            json_data: JSON data
            headers: Additional headers
            verify_ssl: Verify SSL certificates
            
        Returns:
            Response object
        """
        # Apply rate limiting
        self._wait_for_rate_limit(url)
        
        # Merge headers
        request_headers = self.DEFAULT_HEADERS.copy()
        if headers:
            request_headers.update(headers)
        
        try:
            response = self.session.post(
                url,
                data=data,
                json=json_data,
                headers=request_headers,
                timeout=self.timeout,
                proxies=self.proxies,
                verify=verify_ssl
            )
            
            logger.debug(f"POST {url} -> {response.status_code}")
            return response
            
        except Exception as e:
            logger.error(f"POST request failed: {url} - {e}")
            raise
    
    def head(self, url: str, **kwargs) -> requests.Response:
        """Send HEAD request with rate limiting."""
        self._wait_for_rate_limit(url)
        return self.session.head(url, timeout=self.timeout, proxies=self.proxies, **kwargs)
    
    def download_file(
        self,
        url: str,
        output_path: str,
        chunk_size: int = 8192,
        max_size: int = 100 * 1024 * 1024  # 100MB
    ) -> bool:
        """
        Download file with size limit and progress.
        
        Args:
            url: File URL
            output_path: Save location
            chunk_size: Download chunk size
            max_size: Maximum file size
            
        Returns:
            True if successful, False otherwise
        """
        self._wait_for_rate_limit(url)
        
        try:
            with self.session.get(url, stream=True, timeout=self.timeout, proxies=self.proxies) as response:
                response.raise_for_status()
                
                # Check content length
                content_length = response.headers.get('Content-Length')
                if content_length and int(content_length) > max_size:
                    logger.warning(f"File too large: {url} ({int(content_length)} bytes)")
                    return False
                
                # Download in chunks
                downloaded = 0
                with open(output_path, 'wb') as f:
                    for chunk in response.iter_content(chunk_size=chunk_size):
                        if chunk:
                            f.write(chunk)
                            downloaded += len(chunk)
                            
                            # Check size limit
                            if downloaded > max_size:
                                logger.warning(f"Download exceeded max size: {url}")
                                return False
                
                logger.info(f"Downloaded {url} -> {output_path} ({downloaded} bytes)")
                return True
                
        except Exception as e:
            logger.error(f"Download failed: {url} - {e}")
            return False
    
    def close(self):
        """Close session and cleanup."""
        self.session.close()
        logger.debug("HTTP client closed")
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
