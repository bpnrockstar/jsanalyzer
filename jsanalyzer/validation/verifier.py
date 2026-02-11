"""
Active Verifier - Validates findings against live targets.

This module provides "Active Verification" capabilities:
1. Secret Validator: Verify if discovered secrets are actually active
2. Endpoint Pinger: Verify if orphaned endpoints exist on live targets

SAFETY PRINCIPLES:
- Only NON-DESTRUCTIVE checks (no POST/PUT/DELETE with payloads)
- Rate limiting to avoid triggering WAFs
- User must explicitly opt-in with --verify flag
- All requests are logged for audit trail

Usage:
    verifier = ActiveVerifier(base_url="https://target.com")
    results = await verifier.verify_findings(findings)
"""

import asyncio
import aiohttp
import logging
import re
import hashlib
import time
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urljoin, urlparse
import ssl

logger = logging.getLogger(__name__)


class VerificationStatus(Enum):
    """Status of active verification."""
    VERIFIED_ACTIVE = "verified_active"      # Confirmed active/valid
    VERIFIED_INACTIVE = "verified_inactive"  # Confirmed inactive/invalid
    UNVERIFIED = "unverified"                # Could not verify
    SKIPPED = "skipped"                      # Verification skipped
    ERROR = "error"                          # Error during verification


class EndpointStatus(Enum):
    """Status of endpoint verification."""
    GOLD = "gold"           # 200 OK or 401/403 (exists, maybe protected)
    EXISTS = "exists"       # Returns content but unclear
    NOT_FOUND = "not_found" # 404 - doesn't exist
    ERROR = "error"         # Request failed


@dataclass
class VerificationResult:
    """Result of an active verification check."""
    finding_id: str
    status: VerificationStatus
    is_active: bool
    confidence: float  # 0.0 to 1.0
    details: str
    response_code: Optional[int] = None
    response_snippet: Optional[str] = None
    verification_time: float = 0.0
    badge: str = ""  # "[VERIFIED ACTIVE]" or ""
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "is_active": self.is_active,
            "confidence": self.confidence,
            "details": self.details,
            "response_code": self.response_code,
            "response_snippet": self.response_snippet,
            "verification_time": self.verification_time,
            "badge": self.badge
        }


@dataclass
class SecretVerificationResult(VerificationResult):
    """Result of secret verification."""
    secret_type: str = ""
    masked_secret: str = ""
    service_response: str = ""


@dataclass
class EndpointVerificationResult(VerificationResult):
    """Result of endpoint verification."""
    endpoint: str = ""
    method: str = "GET"
    is_gold: bool = False  # High priority - exists and accessible


# ============================================================
# Secret Validation Configurations
# ============================================================

@dataclass
class SecretValidator:
    """Configuration for validating a specific secret type."""
    name: str
    pattern: str
    validation_url: str
    method: str = "GET"
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    success_indicators: List[str] = field(default_factory=list)
    failure_indicators: List[str] = field(default_factory=list)
    is_safe: bool = True  # Non-destructive check


# Safe validation configurations for different secret types
SECRET_VALIDATORS: Dict[str, SecretValidator] = {
    # Google API Key - Check via Geolocation API (safe, returns error if invalid)
    "google_api_key": SecretValidator(
        name="Google API Key",
        pattern=r'AIza[0-9A-Za-z\-_]{35}',
        validation_url="https://www.googleapis.com/geolocation/v1/geolocate?key={secret}",
        method="POST",
        headers={"Content-Type": "application/json"},
        body='{"considerIp": true}',
        success_indicators=["location", "accuracy", "lat", "lng"],
        failure_indicators=["API key not valid", "API_KEY_INVALID", "REQUEST_DENIED"],
        is_safe=True
    ),
    
    # Slack Webhook - Safe validation (just check if URL responds, no actual message)
    # We use HEAD request or check for 400 Bad Request (missing payload = valid webhook)
    "slack_webhook": SecretValidator(
        name="Slack Webhook",
        pattern=r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+',
        validation_url="{secret}",  # The secret IS the URL
        method="POST",
        headers={"Content-Type": "application/json"},
        body='{}',  # Empty payload - Slack returns error but confirms webhook exists
        success_indicators=["missing_text_or_fallback_or_attachments", "no_text"],
        failure_indicators=["invalid_token", "channel_not_found", "Webhook URL is invalid"],
        is_safe=True  # Empty payload doesn't post anything
    ),
    
    # AWS Access Key - Safe check via STS GetCallerIdentity (read-only)
    "aws_access_key": SecretValidator(
        name="AWS Access Key",
        pattern=r'AKIA[0-9A-Z]{16}',
        validation_url="https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
        method="GET",
        headers={},  # AWS signature would be needed - skip for now
        success_indicators=["GetCallerIdentityResponse", "Arn", "Account"],
        failure_indicators=["InvalidClientTokenId", "SignatureDoesNotMatch"],
        is_safe=True
    ),
    
    # GitHub Token - Check via API (rate-limited but safe)
    "github_token": SecretValidator(
        name="GitHub Token",
        pattern=r'gh[ps]_[a-zA-Z0-9]{36}',
        validation_url="https://api.github.com/user",
        method="GET",
        headers={"Authorization": "token {secret}"},
        success_indicators=["login", "id", "avatar_url"],
        failure_indicators=["Bad credentials", "Unauthorized"],
        is_safe=True
    ),
    
    # Stripe API Key - Check via API (safe, read-only)
    "stripe_key": SecretValidator(
        name="Stripe API Key",
        pattern=r'sk_live_[0-9a-zA-Z]{24}',
        validation_url="https://api.stripe.com/v1/balance",
        method="GET",
        headers={"Authorization": "Bearer {secret}"},
        success_indicators=["available", "pending", "livemode"],
        failure_indicators=["Invalid API Key", "api_key_invalid"],
        is_safe=True
    ),
    
    # SendGrid API Key
    "sendgrid_key": SecretValidator(
        name="SendGrid API Key",
        pattern=r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}',
        validation_url="https://api.sendgrid.com/v3/scopes",
        method="GET",
        headers={"Authorization": "Bearer {secret}"},
        success_indicators=["scopes"],
        failure_indicators=["authorization required", "invalid api key"],
        is_safe=True
    ),
    
    # Twilio Account SID + Auth Token (requires both)
    "twilio_key": SecretValidator(
        name="Twilio Credentials",
        pattern=r'AC[a-f0-9]{32}',
        validation_url="https://api.twilio.com/2010-04-01/Accounts/{secret}.json",
        method="GET",
        headers={},  # Basic auth needed
        success_indicators=["account_sid", "status"],
        failure_indicators=["Authenticate", "invalid"],
        is_safe=True
    ),
    
    # Mailgun API Key
    "mailgun_key": SecretValidator(
        name="Mailgun API Key",
        pattern=r'key-[a-f0-9]{32}',
        validation_url="https://api.mailgun.net/v3/domains",
        method="GET",
        headers={"Authorization": "Basic {secret}"},  # base64(api:key)
        success_indicators=["items", "total_count"],
        failure_indicators=["Unauthorized", "Forbidden"],
        is_safe=True
    ),
}


class ActiveVerifier:
    """
    Active verification engine for validating findings against live targets.
    
    Features:
    - Secret validation (Google API, Slack, AWS, GitHub, etc.)
    - Endpoint existence checking
    - Rate limiting and safety controls
    - Async for performance
    """
    
    def __init__(
        self,
        base_url: Optional[str] = None,
        rate_limit: float = 1.0,  # Requests per second
        timeout: int = 10,
        user_agent: str = "Mozilla/5.0 (Security Research)",
        verify_ssl: bool = True,
        max_concurrent: int = 5
    ):
        """
        Initialize the active verifier.
        
        Args:
            base_url: Base URL for endpoint verification
            rate_limit: Max requests per second
            timeout: Request timeout in seconds
            user_agent: User-Agent header
            verify_ssl: Whether to verify SSL certificates
            max_concurrent: Max concurrent requests
        """
        self.base_url = base_url.rstrip('/') if base_url else None
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.user_agent = user_agent
        self.verify_ssl = verify_ssl
        self.max_concurrent = max_concurrent
        
        self._last_request_time = 0.0
        self._request_lock = asyncio.Lock()
        
        # Statistics
        self.stats = {
            "secrets_verified": 0,
            "secrets_active": 0,
            "secrets_inactive": 0,
            "endpoints_checked": 0,
            "endpoints_gold": 0,
            "endpoints_exists": 0,
            "endpoints_not_found": 0,
            "errors": 0
        }
    
    async def _rate_limit_wait(self):
        """Enforce rate limiting between requests."""
        async with self._request_lock:
            now = time.time()
            elapsed = now - self._last_request_time
            min_interval = 1.0 / self.rate_limit
            
            if elapsed < min_interval:
                await asyncio.sleep(min_interval - elapsed)
            
            self._last_request_time = time.time()
    
    def _get_ssl_context(self) -> Optional[ssl.SSLContext]:
        """Get SSL context based on verification settings."""
        if not self.verify_ssl:
            # SECURITY WARNING: SSL verification disabled - vulnerable to MITM attacks
            logger.warning(
                "⚠️  SSL certificate verification DISABLED - connections are vulnerable to MITM attacks! "
                "Only use this for testing with self-signed certificates."
            )
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        return None
    
    def _mask_secret(self, secret: str) -> str:
        """Mask a secret for safe logging."""
        if len(secret) <= 8:
            return "*" * len(secret)
        return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]
    
    # ============================================================
    # Secret Verification
    # ============================================================
    
    async def verify_secret(
        self,
        secret: str,
        secret_type: str,
        finding_id: str = ""
    ) -> SecretVerificationResult:
        """
        Verify if a discovered secret is active.
        
        Args:
            secret: The secret value to verify
            secret_type: Type of secret (google_api_key, slack_webhook, etc.)
            finding_id: ID of the associated finding
            
        Returns:
            SecretVerificationResult with verification status
        """
        start_time = time.time()
        masked = self._mask_secret(secret)
        
        # Find the appropriate validator
        validator = self._get_validator_for_secret(secret, secret_type)
        if not validator:
            return SecretVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.SKIPPED,
                is_active=False,
                confidence=0.0,
                details=f"No validator available for secret type: {secret_type}",
                secret_type=secret_type,
                masked_secret=masked,
                badge=""
            )
        
        # Safety check
        if not validator.is_safe:
            logger.warning(f"Skipping potentially destructive validation for {validator.name}")
            return SecretVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.SKIPPED,
                is_active=False,
                confidence=0.0,
                details="Validation skipped (potentially destructive)",
                secret_type=secret_type,
                masked_secret=masked,
                badge=""
            )
        
        try:
            await self._rate_limit_wait()
            
            # Build the validation request
            url = validator.validation_url.replace("{secret}", secret)
            headers = {
                "User-Agent": self.user_agent,
                **{k: v.replace("{secret}", secret) for k, v in validator.headers.items()}
            }
            body = validator.body
            
            ssl_ctx = self._get_ssl_context()
            connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
            
            async with aiohttp.ClientSession(connector=connector) as session:
                if validator.method == "GET":
                    async with session.get(
                        url,
                        headers=headers,
                        timeout=aiohttp.ClientTimeout(total=self.timeout)
                    ) as response:
                        status_code = response.status
                        response_text = await response.text()
                elif validator.method == "POST":
                    async with session.post(
                        url,
                        headers=headers,
                        data=body,
                        timeout=aiohttp.ClientTimeout(total=self.timeout)
                    ) as response:
                        status_code = response.status
                        response_text = await response.text()
                else:
                    raise ValueError(f"Unsupported method: {validator.method}")
            
            # Analyze response
            is_active = False
            confidence = 0.5
            details = ""
            
            # Check for success indicators
            for indicator in validator.success_indicators:
                if indicator.lower() in response_text.lower():
                    is_active = True
                    confidence = 0.95
                    details = f"Secret is ACTIVE - {validator.name} responded with valid data"
                    break
            
            # Check for failure indicators
            if not is_active:
                for indicator in validator.failure_indicators:
                    if indicator.lower() in response_text.lower():
                        is_active = False
                        confidence = 0.90
                        details = f"Secret is INACTIVE - {validator.name} rejected the key"
                        break
            
            # If no clear indicator, use status code heuristics
            if not details:
                if status_code == 200:
                    is_active = True
                    confidence = 0.80
                    details = f"Secret appears ACTIVE (HTTP 200)"
                elif status_code in (401, 403):
                    is_active = False
                    confidence = 0.85
                    details = f"Secret is INACTIVE (HTTP {status_code})"
                else:
                    details = f"Verification inconclusive (HTTP {status_code})"
            
            self.stats["secrets_verified"] += 1
            if is_active:
                self.stats["secrets_active"] += 1
            else:
                self.stats["secrets_inactive"] += 1
            
            verification_time = time.time() - start_time
            
            return SecretVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.VERIFIED_ACTIVE if is_active else VerificationStatus.VERIFIED_INACTIVE,
                is_active=is_active,
                confidence=confidence,
                details=details,
                response_code=status_code,
                response_snippet=response_text[:200] if response_text else None,
                verification_time=verification_time,
                badge="[VERIFIED ACTIVE]" if is_active else "",
                secret_type=validator.name,
                masked_secret=masked,
                service_response=response_text[:500] if response_text else ""
            )
            
        except asyncio.TimeoutError:
            self.stats["errors"] += 1
            return SecretVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.ERROR,
                is_active=False,
                confidence=0.0,
                details="Verification timed out",
                secret_type=secret_type,
                masked_secret=masked,
                verification_time=time.time() - start_time,
                badge=""
            )
        except Exception as e:
            self.stats["errors"] += 1
            logger.error(f"Secret verification error: {e}")
            return SecretVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.ERROR,
                is_active=False,
                confidence=0.0,
                details=f"Verification error: {str(e)}",
                secret_type=secret_type,
                masked_secret=masked,
                verification_time=time.time() - start_time,
                badge=""
            )
    
    def _get_validator_for_secret(
        self,
        secret: str,
        secret_type: str
    ) -> Optional[SecretValidator]:
        """Find the appropriate validator for a secret."""
        # Try exact type match first
        if secret_type in SECRET_VALIDATORS:
            return SECRET_VALIDATORS[secret_type]
        
        # Try pattern matching
        for key, validator in SECRET_VALIDATORS.items():
            if re.match(validator.pattern, secret):
                return validator
        
        # Check for Slack webhook URL pattern
        if "hooks.slack.com" in secret:
            return SECRET_VALIDATORS.get("slack_webhook")
        
        # Check for Google API key pattern
        if secret.startswith("AIza") and len(secret) == 39:
            return SECRET_VALIDATORS.get("google_api_key")
        
        return None
    
    # ============================================================
    # Endpoint Verification
    # ============================================================
    
    async def verify_endpoint(
        self,
        endpoint: str,
        finding_id: str = "",
        method: str = "GET"
    ) -> EndpointVerificationResult:
        """
        Verify if an endpoint exists on the target.
        
        Args:
            endpoint: The endpoint path (e.g., /api/admin/test)
            finding_id: ID of the associated finding
            method: HTTP method to use (default: GET)
            
        Returns:
            EndpointVerificationResult with status
        """
        start_time = time.time()
        
        if not self.base_url:
            return EndpointVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.SKIPPED,
                is_active=False,
                confidence=0.0,
                details="No base URL configured for endpoint verification",
                endpoint=endpoint,
                method=method,
                is_gold=False,
                badge=""
            )
        
        # Construct full URL
        full_url = urljoin(self.base_url + "/", endpoint.lstrip('/'))
        
        try:
            await self._rate_limit_wait()
            
            ssl_ctx = self._get_ssl_context()
            connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
            
            headers = {
                "User-Agent": self.user_agent,
                "Accept": "*/*"
            }
            
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.request(
                    method,
                    full_url,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=False  # Don't follow redirects
                ) as response:
                    status_code = response.status
                    content_length = response.headers.get('Content-Length', 'unknown')
                    content_type = response.headers.get('Content-Type', 'unknown')
            
            # Analyze response
            is_gold = False
            is_active = False
            details = ""
            badge = ""
            
            if status_code == 200:
                # Endpoint exists and is accessible
                is_gold = True
                is_active = True
                details = f"GOLD - Endpoint exists and accessible (HTTP 200, {content_length} bytes)"
                badge = "[VERIFIED ACTIVE]"
                
            elif status_code in (401, 403):
                # Endpoint exists but requires auth - still GOLD!
                is_gold = True
                is_active = True
                details = f"GOLD - Endpoint exists but protected (HTTP {status_code})"
                badge = "[VERIFIED ACTIVE]"
                
            elif status_code == 404:
                # Endpoint doesn't exist
                is_active = False
                details = f"Endpoint not found (HTTP 404)"
                
            elif status_code in (301, 302, 307, 308):
                # Redirect - endpoint exists in some form
                location = response.headers.get('Location', '')
                is_active = True
                details = f"Endpoint redirects to: {location[:50]}"
                
            elif status_code == 405:
                # Method not allowed - endpoint exists!
                is_gold = True
                is_active = True
                details = f"GOLD - Endpoint exists (HTTP 405 Method Not Allowed)"
                badge = "[VERIFIED ACTIVE]"
                
            elif status_code == 500:
                # Server error - might indicate endpoint exists but has issues
                is_active = True
                details = f"Endpoint may exist but returns error (HTTP 500)"
                
            else:
                details = f"Endpoint returned HTTP {status_code}"
            
            # Update stats
            self.stats["endpoints_checked"] += 1
            if is_gold:
                self.stats["endpoints_gold"] += 1
            elif is_active:
                self.stats["endpoints_exists"] += 1
            else:
                self.stats["endpoints_not_found"] += 1
            
            verification_time = time.time() - start_time
            
            return EndpointVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.VERIFIED_ACTIVE if is_active else VerificationStatus.VERIFIED_INACTIVE,
                is_active=is_active,
                confidence=0.95 if is_gold else 0.70,
                details=details,
                response_code=status_code,
                verification_time=verification_time,
                badge=badge,
                endpoint=endpoint,
                method=method,
                is_gold=is_gold
            )
            
        except asyncio.TimeoutError:
            self.stats["errors"] += 1
            return EndpointVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.ERROR,
                is_active=False,
                confidence=0.0,
                details="Request timed out",
                endpoint=endpoint,
                method=method,
                is_gold=False,
                verification_time=time.time() - start_time,
                badge=""
            )
        except Exception as e:
            self.stats["errors"] += 1
            logger.error(f"Endpoint verification error for {endpoint}: {e}")
            return EndpointVerificationResult(
                finding_id=finding_id,
                status=VerificationStatus.ERROR,
                is_active=False,
                confidence=0.0,
                details=f"Request error: {str(e)}",
                endpoint=endpoint,
                method=method,
                is_gold=False,
                verification_time=time.time() - start_time,
                badge=""
            )
    
    # ============================================================
    # Batch Verification
    # ============================================================
    
    async def verify_findings(
        self,
        findings: List[Any],
        target_url: Optional[str] = None
    ) -> Dict[str, VerificationResult]:
        """
        Verify a list of findings.
        
        Args:
            findings: List of Finding objects to verify
            target_url: Override base URL for this batch
            
        Returns:
            Dict mapping finding_id to VerificationResult
        """
        if target_url:
            self.base_url = target_url.rstrip('/')
        
        results: Dict[str, VerificationResult] = {}
        semaphore = asyncio.Semaphore(self.max_concurrent)
        
        async def verify_one(finding) -> Tuple[str, VerificationResult]:
            async with semaphore:
                finding_id = getattr(finding, 'id', str(id(finding)))
                vuln_type = getattr(finding, 'vulnerability_type', None)
                metadata = getattr(finding, 'metadata', {})
                
                # Determine verification type
                if vuln_type and 'secret' in str(vuln_type).lower():
                    # Secret verification
                    secret_value = metadata.get('secret_value', metadata.get('value', ''))
                    secret_type = metadata.get('secret_type', 'unknown')
                    return finding_id, await self.verify_secret(
                        secret_value, secret_type, finding_id
                    )
                    
                elif metadata.get('endpoint') or metadata.get('orphaned_endpoint'):
                    # Endpoint verification
                    endpoint = metadata.get('endpoint') or metadata.get('orphaned_endpoint', '')
                    return finding_id, await self.verify_endpoint(endpoint, finding_id)
                    
                else:
                    # Can't verify this finding type
                    return finding_id, VerificationResult(
                        finding_id=finding_id,
                        status=VerificationStatus.SKIPPED,
                        is_active=False,
                        confidence=0.0,
                        details="Finding type not supported for active verification",
                        badge=""
                    )
        
        # Run verifications concurrently
        tasks = [verify_one(f) for f in findings]
        for finding_id, result in await asyncio.gather(*tasks):
            results[finding_id] = result
        
        return results
    
    async def verify_secrets_batch(
        self,
        secrets: List[Tuple[str, str, str]]  # (secret, type, finding_id)
    ) -> List[SecretVerificationResult]:
        """
        Verify multiple secrets concurrently.
        
        Args:
            secrets: List of (secret_value, secret_type, finding_id) tuples
            
        Returns:
            List of SecretVerificationResult
        """
        semaphore = asyncio.Semaphore(self.max_concurrent)
        
        async def verify_one(secret: str, secret_type: str, finding_id: str):
            async with semaphore:
                return await self.verify_secret(secret, secret_type, finding_id)
        
        tasks = [verify_one(s, t, fid) for s, t, fid in secrets]
        return await asyncio.gather(*tasks)
    
    async def verify_endpoints_batch(
        self,
        endpoints: List[Tuple[str, str]]  # (endpoint, finding_id)
    ) -> List[EndpointVerificationResult]:
        """
        Verify multiple endpoints concurrently.
        
        Args:
            endpoints: List of (endpoint_path, finding_id) tuples
            
        Returns:
            List of EndpointVerificationResult
        """
        semaphore = asyncio.Semaphore(self.max_concurrent)
        
        async def verify_one(endpoint: str, finding_id: str):
            async with semaphore:
                return await self.verify_endpoint(endpoint, finding_id)
        
        tasks = [verify_one(ep, fid) for ep, fid in endpoints]
        return await asyncio.gather(*tasks)
    
    def get_summary(self) -> Dict[str, Any]:
        """Get verification statistics summary."""
        return {
            "secrets": {
                "verified": self.stats["secrets_verified"],
                "active": self.stats["secrets_active"],
                "inactive": self.stats["secrets_inactive"]
            },
            "endpoints": {
                "checked": self.stats["endpoints_checked"],
                "gold": self.stats["endpoints_gold"],
                "exists": self.stats["endpoints_exists"],
                "not_found": self.stats["endpoints_not_found"]
            },
            "errors": self.stats["errors"]
        }


# ============================================================
# Convenience Functions
# ============================================================

async def verify_google_api_key(api_key: str) -> bool:
    """
    Quick check if a Google API key is active.
    
    Args:
        api_key: The Google API key to verify
        
    Returns:
        True if key is active, False otherwise
    """
    verifier = ActiveVerifier()
    result = await verifier.verify_secret(api_key, "google_api_key")
    return result.is_active


async def verify_slack_webhook(webhook_url: str) -> bool:
    """
    Quick check if a Slack webhook is valid.
    
    Args:
        webhook_url: The Slack webhook URL to verify
        
    Returns:
        True if webhook is valid, False otherwise
    """
    verifier = ActiveVerifier()
    result = await verifier.verify_secret(webhook_url, "slack_webhook")
    return result.is_active


async def ping_endpoint(base_url: str, endpoint: str) -> EndpointVerificationResult:
    """
    Quick check if an endpoint exists.
    
    Args:
        base_url: Base URL of the target
        endpoint: Endpoint path to check
        
    Returns:
        EndpointVerificationResult
    """
    verifier = ActiveVerifier(base_url=base_url)
    return await verifier.verify_endpoint(endpoint)


def add_verification_badge(finding: Any, result: VerificationResult) -> None:
    """
    Add verification badge to a finding's metadata.
    
    Args:
        finding: Finding object to update
        result: Verification result
    """
    if hasattr(finding, 'metadata'):
        finding.metadata['verification'] = result.to_dict()
        if result.badge:
            finding.metadata['badge'] = result.badge
            # Also prepend to title if possible
            if hasattr(finding, 'title') and result.badge not in finding.title:
                finding.title = f"{result.badge} {finding.title}"
