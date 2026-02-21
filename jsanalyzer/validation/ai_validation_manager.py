"""
AI-powered Validation Manager for Zero False Positive Architecture.
Integrates with Groq/Gemini for exploitability proof validation.
"""

import asyncio
import hashlib
import json
import logging
import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)


@dataclass
class AIValidationResult:
    """Result from AI validation."""
    finding_id: str
    is_exploitable: bool
    confidence: float  # 0-1
    payload: Optional[str] = None
    explanation: str = ""
    ai_provider: str = ""
    cached: bool = False
    timestamp: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "is_exploitable": self.is_exploitable,
            "confidence": self.confidence,
            "payload": self.payload,
            "explanation": self.explanation,
            "ai_provider": self.ai_provider,
            "cached": self.cached,
            "timestamp": self.timestamp.isoformat()
        }


class RateLimiter:
    """Token bucket rate limiter for API calls."""
    
    def __init__(self, requests_per_minute: int = 15):
        self.rpm = requests_per_minute
        self.interval = 60.0 / requests_per_minute
        self.last_request = 0.0
        self._lock = asyncio.Lock()
    
    async def acquire(self) -> None:
        """Wait until a request can be made."""
        async with self._lock:
            now = time.time()
            elapsed = now - self.last_request
            if elapsed < self.interval:
                wait_time = self.interval - elapsed
                await asyncio.sleep(wait_time)
            self.last_request = time.time()
    
    def reset(self) -> None:
        """Reset the rate limiter."""
        self.last_request = 0.0


class ValidationCache:
    """Cache for AI validation results to avoid duplicate API calls."""
    
    def __init__(self, cache_file: Optional[Path] = None):
        self._cache: Dict[str, AIValidationResult] = {}
        self.cache_file = cache_file
        self._load_cache()
    
    def _generate_key(self, code_snippet: str, vuln_type: str, flow_path: str) -> str:
        """Generate cache key from code pattern using semantic hashing."""
        import re
        
        # 1. Strip comments
        # Single line
        code = re.sub(r'//.*', '', code_snippet)
        # Multi line
        code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)
        
        # 2. Normalize whitespace (tabs, newlines -> single space)
        code = re.sub(r'\s+', ' ', code).strip()
        
        # 3. Normalize quotes ( unify ' and " )
        code = code.replace("'", '"')
        
        # 4. Lowercase
        normalized = code.lower()
        
        content = f"{normalized}|{vuln_type}"
        # Note: We exclude flow_path variables names ideally, but flow_path string "source -> sink"
        # usually contains variable names. If we want semantic reuse, we might want to relax this.
        # But different paths might mean different exploitability (e.g. one filtered, one not).
        # So keeping flow_path is safer for correctness, even if it reduces cache hits on renamed vars.
        content += f"|{flow_path}"
        
        return hashlib.sha256(content.encode()).hexdigest()[:32]
    
    def get(self, code_snippet: str, vuln_type: str, flow_path: str) -> Optional[AIValidationResult]:
        """Get cached result if exists."""
        key = self._generate_key(code_snippet, vuln_type, flow_path)
        result = self._cache.get(key)
        if result:
            result.cached = True
            logger.debug(f"Cache hit for pattern: {key[:8]}...")
        return result
    
    def set(self, code_snippet: str, vuln_type: str, flow_path: str, result: AIValidationResult) -> None:
        """Store result in cache."""
        key = self._generate_key(code_snippet, vuln_type, flow_path)
        self._cache[key] = result
        self._save_cache()
    
    def _load_cache(self) -> None:
        """Load cache from file."""
        if self.cache_file and self.cache_file.exists():
            try:
                with open(self.cache_file, 'r') as f:
                    data = json.load(f)
                    for key, val in data.items():
                        self._cache[key] = AIValidationResult(
                            finding_id=val.get("finding_id", ""),
                            is_exploitable=val.get("is_exploitable", False),
                            confidence=val.get("confidence", 0.0),
                            payload=val.get("payload"),
                            explanation=val.get("explanation", ""),
                            ai_provider=val.get("ai_provider", ""),
                            cached=True
                        )
            except Exception as e:
                logger.warning(f"Failed to load cache: {e}")
    
    def _save_cache(self) -> None:
        """Save cache to file."""
        if self.cache_file:
            try:
                self.cache_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self.cache_file, 'w') as f:
                    json.dump({k: v.to_dict() for k, v in self._cache.items()}, f, indent=2)
            except Exception as e:
                logger.warning(f"Failed to save cache: {e}")
    
    def clear(self) -> None:
        """Clear the cache."""
        self._cache.clear()
        if self.cache_file and self.cache_file.exists():
            self.cache_file.unlink()
    
    @property
    def size(self) -> int:
        return len(self._cache)


# =============================================================================
# BUG HUNTER SYSTEM PROMPT (shared across all AI providers)
# =============================================================================
BUG_HUNTER_SYSTEM_PROMPT = """You are an elite Bug Bounty Hunter and JavaScript security researcher with 15+ years of experience.
You are validating potential vulnerabilities found by an automated scanner. Your job is to ELIMINATE false positives.

## CRITICAL RULES — Think Like a Human Researcher:

1. **IGNORE BOILERPLATE**: Webpack runtime, polyfills, minified library code (lodash, jQuery, React internals) — these are NOT vulnerabilities.
2. **TRACE THE FLOW**: Identify a concrete SOURCE (user input) → SINK (dangerous operation) path. If the flow is broken by sanitization, encoding, or validation, it is NOT exploitable.
3. **CONTEXT MATTERS**:
   - A variable named `password` inside `validatePasswordStrength()` is SAFE (it's being validated, not leaked).
   - A variable named `password` inside `sendAnalytics()` or `console.log()` is a LEAK.
   - Test/mock/example code is NOT a real vulnerability.
4. **REQUIRE A WORKING PAYLOAD**: Only mark as exploitable if you can describe a concrete attack with a working payload.
5. **FOCUS ON HIGH-VALUE BUGS**: Auth bypasses, IDOR, prototype pollution, SSRF, secrets exposure, JWT attacks — these are what pay bounties.

## When Evaluating:
- If sanitization exists (DOMPurify, escapeHtml, encodeURIComponent, parameterized queries) → FALSE POSITIVE
- If the code is behind authentication/authorization checks that cannot be bypassed → FALSE POSITIVE
- If the "secret" is a public key (Firebase web config, Stripe publishable key, reCAPTCHA site key) → FALSE POSITIVE
- If the "vulnerability" is standard framework behavior (Next.js routing, React state) → FALSE POSITIVE

Respond ONLY with valid JSON. No markdown, no explanation outside the JSON."""


class AIProvider:
    """Base class for AI providers."""
    
    async def validate(self, prompt: str) -> Dict[str, Any]:
        raise NotImplementedError


class GroqProvider(AIProvider):
    """Groq API provider for fast inference."""
    
    def __init__(self, api_key: str, model: str = "llama-3.1-70b-versatile"):
        self.api_key = api_key
        self.model = model
        self.base_url = "https://api.groq.com/openai/v1/chat/completions"
    
    async def validate(self, prompt: str) -> Dict[str, Any]:
        import aiohttp
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": BUG_HUNTER_SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.1,
            "max_tokens": 2000,
            "response_format": {"type": "json_object"}
        }
        
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=60)
        ) as session:
            async with session.post(self.base_url, headers=headers, json=payload) as resp:
                if resp.status == 429:
                    retry_after = int(resp.headers.get("Retry-After", "5"))
                    logger.warning(f"Groq rate limited, waiting {retry_after}s...")
                    await asyncio.sleep(retry_after)
                    raise Exception(f"Rate limited (retry after {retry_after}s)")
                if resp.status != 200:
                    error = await resp.text()
                    raise Exception(f"Groq API error ({resp.status}): {error}")
                data = await resp.json()
                content = data["choices"][0]["message"]["content"]
                return json.loads(content)


class GeminiProvider(AIProvider):
    """Google Gemini API provider with API key rotation."""
    
    # Quota exceeded error patterns (must be specific to avoid false matches)
    QUOTA_ERROR_PATTERNS = [
        "quota exceeded", "quota_exceeded", "resource_exhausted", 
        "resource exhausted", "rate limit", "rate_limit", "ratelimit",
        "429", "too many requests", "limit exceeded", "requests per minute"
    ]
    
    def __init__(self, api_keys: List[str], model: str = "gemini-pro"):
        """
        Initialize Gemini provider with multiple API keys for rotation.
        
        Args:
            api_keys: List of API keys (supports up to 10 keys for rotation)
            model: Gemini model to use
        """
        # Filter out empty keys
        self.api_keys = [k for k in api_keys if k and k.strip()]
        if not self.api_keys:
            raise ValueError("At least one valid Gemini API key is required")
        
        self.model = model
        self._current_key_index = 0
        self._exhausted_keys: set = set()  # Track keys that hit quota
        self._request_count = 0
        logger.info(f"GeminiProvider initialized with {len(self.api_keys)} API key(s)")
    
    def _get_next_key(self) -> Optional[str]:
        """
        Get the next available API key using round-robin rotation.
        
        Returns:
            Next API key, or None if all keys are exhausted
        """
        # If all keys are exhausted, try resetting (quota might have refreshed)
        if len(self._exhausted_keys) >= len(self.api_keys):
            logger.warning("All API keys exhausted, resetting to retry...")
            self._exhausted_keys.clear()
        
        # Round-robin through keys
        attempts = 0
        while attempts < len(self.api_keys):
            key = self.api_keys[self._current_key_index]
            self._current_key_index = (self._current_key_index + 1) % len(self.api_keys)
            
            if key not in self._exhausted_keys:
                return key
            attempts += 1
        
        return None
    
    def _is_quota_error(self, error: Exception) -> bool:
        """Check if the error is a quota/rate limit error."""
        error_str = str(error).lower()
        return any(pattern in error_str for pattern in self.QUOTA_ERROR_PATTERNS)
    
    async def validate(self, prompt: str) -> Dict[str, Any]:
        """Validate with automatic key rotation on quota errors."""
        try:
            import google.generativeai as genai
        except ImportError:
            raise ImportError("google-generativeai required. pip install google-generativeai")
        
        # Prepend system prompt to user prompt for Gemini (no system role)
        full_prompt = f"{BUG_HUNTER_SYSTEM_PROMPT}\n\n---\n\n{prompt}"
        
        last_error = None
        keys_tried = 0
        
        while keys_tried < len(self.api_keys):
            api_key = self._get_next_key()
            if not api_key:
                break
            
            try:
                self._request_count += 1
                logger.debug(f"Using Gemini API key #{self.api_keys.index(api_key) + 1} (request #{self._request_count})")
                
                genai.configure(api_key=api_key)
                model = genai.GenerativeModel(self.model)
                response = await asyncio.to_thread(
                    model.generate_content,
                    full_prompt,
                    generation_config={"temperature": 0.1, "max_output_tokens": 2000}
                )
                
                # Parse JSON from response
                text = response.text
                # Try to extract JSON
                if "```json" in text:
                    text = text.split("```json")[1].split("```")[0]
                elif "```" in text:
                    text = text.split("```")[1].split("```")[0]
                
                return json.loads(text.strip())
                
            except Exception as e:
                last_error = e
                
                if self._is_quota_error(e):
                    logger.warning(f"Quota exceeded for API key #{self.api_keys.index(api_key) + 1}, rotating...")
                    self._exhausted_keys.add(api_key)
                    keys_tried += 1
                    continue
                else:
                    # Non-quota error, don't rotate
                    raise
        
        # All keys exhausted
        raise Exception(f"All {len(self.api_keys)} Gemini API keys exhausted: {last_error}")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get API key rotation statistics."""
        return {
            "total_keys": len(self.api_keys),
            "exhausted_keys": len(self._exhausted_keys),
            "current_index": self._current_key_index,
            "total_requests": self._request_count
        }


class OpenAIProvider(AIProvider):
    """OpenAI GPT-4o provider for highest quality analysis."""
    
    # Token limits for GPT-4o
    MAX_INPUT_TOKENS = 12000   # Conservative limit (model supports 128K)
    MAX_SNIPPET_CHARS = 40000  # ~10K tokens for code snippet
    
    def __init__(self, api_key: str, model: str = "gpt-4o"):
        self.api_key = api_key
        self.model = model
        self._client = None
    
    def _get_client(self):
        if self._client is None:
            try:
                from openai import AsyncOpenAI
                self._client = AsyncOpenAI(api_key=self.api_key)
            except ImportError:
                raise ImportError("openai>=1.10.0 required. pip install openai")
        return self._client
    
    def _truncate_prompt(self, prompt: str) -> str:
        """Smart truncation: keep structure, trim the code snippet."""
        if len(prompt) <= self.MAX_SNIPPET_CHARS:
            return prompt
        # Find the code block and truncate it while preserving boundaries
        code_start = prompt.find("```javascript")
        code_end = prompt.find("```", code_start + 13) if code_start != -1 else -1
        if code_start != -1 and code_end != -1:
            code_block = prompt[code_start:code_end + 3]
            lines = code_block.split("\n")
            if len(lines) > 60:
                # Keep first 25 + last 25 lines with truncation marker
                truncated = "\n".join(lines[:25]) + \
                            f"\n// ... [{len(lines) - 50} lines truncated for token limit] ...\n" + \
                            "\n".join(lines[-25:])
                prompt = prompt[:code_start] + truncated + prompt[code_end + 3:]
        return prompt[:self.MAX_SNIPPET_CHARS]
    
    async def validate(self, prompt: str) -> Dict[str, Any]:
        client = self._get_client()
        prompt = self._truncate_prompt(prompt)
        
        try:
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": BUG_HUNTER_SYSTEM_PROMPT},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1,
                max_tokens=2000,
                response_format={"type": "json_object"}
            )
            content = response.choices[0].message.content
            return json.loads(content)
        except Exception as e:
            error_str = str(e).lower()
            if "rate_limit" in error_str or "429" in error_str:
                logger.warning(f"OpenAI rate limited, will retry...")
                await asyncio.sleep(5)
            raise


class AnthropicProvider(AIProvider):
    """Anthropic Claude 3.5 Sonnet provider — excellent code understanding."""
    
    MAX_SNIPPET_CHARS = 50000  # Claude has 200K context, generous limit
    
    def __init__(self, api_key: str, model: str = "claude-3-5-sonnet-20241022"):
        self.api_key = api_key
        self.model = model
        self._client = None
    
    def _get_client(self):
        if self._client is None:
            try:
                from anthropic import AsyncAnthropic
                self._client = AsyncAnthropic(api_key=self.api_key)
            except ImportError:
                raise ImportError("anthropic>=0.18.0 required. pip install anthropic")
        return self._client
    
    def _truncate_prompt(self, prompt: str) -> str:
        """Smart truncation for Claude's generous context."""
        if len(prompt) <= self.MAX_SNIPPET_CHARS:
            return prompt
        code_start = prompt.find("```javascript")
        code_end = prompt.find("```", code_start + 13) if code_start != -1 else -1
        if code_start != -1 and code_end != -1:
            code_block = prompt[code_start:code_end + 3]
            lines = code_block.split("\n")
            if len(lines) > 100:
                truncated = "\n".join(lines[:40]) + \
                            f"\n// ... [{len(lines) - 80} lines truncated] ...\n" + \
                            "\n".join(lines[-40:])
                prompt = prompt[:code_start] + truncated + prompt[code_end + 3:]
        return prompt[:self.MAX_SNIPPET_CHARS]
    
    async def validate(self, prompt: str) -> Dict[str, Any]:
        client = self._get_client()
        prompt = self._truncate_prompt(prompt)
        
        # Claude uses system as a top-level parameter, not a message
        try:
            response = await client.messages.create(
                model=self.model,
                max_tokens=2000,
                system=BUG_HUNTER_SYSTEM_PROMPT,
                messages=[
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1
            )
            content = response.content[0].text
            # Extract JSON from potential markdown wrapping
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]
            return json.loads(content.strip())
        except Exception as e:
            error_str = str(e).lower()
            if "rate_limit" in error_str or "429" in error_str:
                logger.warning(f"Anthropic rate limited, will retry...")
                await asyncio.sleep(5)
            raise


class ValidationManager:
    """
    AI-powered Validation Manager with rate limiting and caching.
    
    Validates high confidence findings by asking AI to prove exploitability.
    Discards findings if AI cannot provide a working payload.
    """
    
    EXPLOITABILITY_PROMPT = """Analyze this JavaScript security vulnerability for REAL exploitability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

Think step-by-step like a bug bounty researcher:
1. Is the SOURCE actually user-controllable? (URL params, postMessage, form input, etc.)
2. Does the data flow UNBROKEN from source to sink?
3. Is there ANY sanitization/encoding/validation in between?
4. Could a real attacker exploit this with a concrete payload?
5. Is this just standard library/framework code doing its normal job?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "concrete working exploit payload if exploitable, null if not",
    "attack_vector": "description of how an attacker would exploit this",
    "prerequisites": ["conditions needed for exploitation"],
    "explanation": "detailed chain-of-thought reasoning for your verdict",
    "false_positive_reason": "if not exploitable, explain why (sanitization found, test code, etc.)"
}}

ZERO FALSE POSITIVES MANDATE: Mark is_exploitable=true ONLY if you can provide a concrete, working payload and the flow is proven unbroken."""

    def __init__(
        self,
        groq_api_key: Optional[str] = None,
        gemini_api_key: Optional[str] = None,
        openai_api_key: Optional[str] = None,
        anthropic_api_key: Optional[str] = None,
        rpm: int = 15,
        cache_file: Optional[Path] = None,
        min_confidence_threshold: float = 0.7,
        ai_mode: str = "strict"
    ):
        """
        Initialize the ValidationManager.
        
        Args:
            groq_api_key: Groq API key (fastest, free tier)
            gemini_api_key: Gemini API key or list of keys (good quality, free tier)
            openai_api_key: OpenAI API key for GPT-4o (best quality, paid)
            anthropic_api_key: Anthropic API key for Claude 3.5 (excellent code analysis, paid)
            rpm: Rate limit in requests per minute
            cache_file: Path to cache file
            min_confidence_threshold: Minimum confidence from AST engine to validate
            ai_mode: "strict" to drop findings AI cannot confirm, "advisory" to tag all findings with AI scores but never drop them.
        """
        self.rate_limiter = RateLimiter(rpm)
        self.cache = ValidationCache(cache_file)
        self.min_confidence = min_confidence_threshold
        self.ai_mode = ai_mode  # "strict" = drop unconfirmed, "advisory" = tag only
        
        # Initialize providers in priority order:
        # 1. Groq (fastest, free) → 2. Gemini (good, free) → 3. Anthropic (best for code) → 4. OpenAI (best overall)
        self.providers: List[AIProvider] = []
        if groq_api_key:
            self.providers.append(GroqProvider(groq_api_key))
            logger.info("Groq provider initialized")
        if gemini_api_key:
            if isinstance(gemini_api_key, str):
                gemini_keys = [gemini_api_key]
            else:
                gemini_keys = list(gemini_api_key)
            self.providers.append(GeminiProvider(gemini_keys))
            logger.info(f"Gemini provider initialized with {len(gemini_keys)} API key(s)")
        if anthropic_api_key:
            self.providers.append(AnthropicProvider(anthropic_api_key))
            logger.info("Anthropic (Claude 3.5) provider initialized")
        if openai_api_key:
            self.providers.append(OpenAIProvider(openai_api_key))
            logger.info("OpenAI (GPT-4o) provider initialized")
        
        if not self.providers:
            logger.warning("No AI providers configured. Set GROQ_API_KEY or GEMINI_API_KEY")
        
        # Stats
        self.stats = {
            "validated": 0,
            "exploitable": 0,
            "discarded": 0,
            "cache_hits": 0,
            "api_calls": 0
        }
    
    async def validate_findings(self, findings: List[Finding]) -> List[Finding]:
        """
        Validate a list of findings using AI.
        
        Phase 6 Enhancement: Smart prioritization — validates highest-bounty
        findings first to maximize API call efficiency.
        
        Supports two modes:
          - "strict":   Only return AI-confirmed exploitable findings (original behavior)
          - "advisory": Tag ALL findings with AI scores but never drop them
        
        Args:
            findings: List of findings from AST engine
        
        Returns:
            List of validated findings (strict: only exploitable; advisory: all tagged)
        """
        validated_findings: List[Finding] = []
        advisory_mode = (self.ai_mode == "advisory")
        
        # Phase 6: Smart prioritization — sort by bounty value
        try:
            from jsanalyzer.validation.vuln_specific_prompts import get_bounty_priority
            prioritized = sorted(
                findings,
                key=lambda f: get_bounty_priority(
                    f.vulnerability_type.value if hasattr(f.vulnerability_type, 'value') else str(f.vulnerability_type)
                ),
                reverse=True  # Highest bounty first
            )
        except ImportError:
            prioritized = findings
        
        # In advisory mode, use a lower confidence threshold to send more to AI
        min_conf = self.min_confidence * 0.5 if advisory_mode else self.min_confidence
        
        for finding in prioritized:
            # Skip very low confidence findings
            if finding.confidence < min_conf * 100:
                if advisory_mode:
                    # Even below threshold in advisory — keep with a tag
                    finding.metadata["ai_advisory"] = "skipped_low_confidence"
                    finding.metadata["ai_confidence"] = 0.0
                    finding.metadata["ai_exploitable"] = False
                    validated_findings.append(finding)
                else:
                    logger.debug(f"Skipping low confidence finding: {finding.confidence}%")
                continue
            
            result = await self.validate_finding(finding)
            
            if result.is_exploitable and result.confidence >= 0.7:
                # Update finding with AI validation
                finding.ai_score = result.confidence
                finding.poc = result.payload
                finding.metadata["ai_validation"] = result.to_dict()
                finding.metadata["ai_advisory"] = "confirmed"
                finding.metadata["ai_confidence"] = result.confidence
                finding.metadata["ai_exploitable"] = True
                
                # Phase 6: Confidence blending — adjust finding score
                finding = self._blend_confidence(finding, result)
                
                validated_findings.append(finding)
                self.stats["exploitable"] += 1
            else:
                if advisory_mode:
                    # Advisory mode: keep finding, tag as unconfirmed
                    finding.metadata["ai_advisory"] = "unconfirmed"
                    finding.metadata["ai_confidence"] = result.confidence if result else 0.0
                    finding.metadata["ai_exploitable"] = False
                    validated_findings.append(finding)
                    logger.debug(f"Advisory: keeping finding {finding.id[:8]} (AI unconfirmed)")
                else:
                    logger.debug(f"Discarding finding {finding.id[:8]}: AI could not prove exploitable")
                self.stats["discarded"] += 1
        
        return validated_findings
    
    async def validate_finding(self, finding: Finding) -> AIValidationResult:
        """
        Validate a single finding using AI.
        
        Args:
            finding: Finding to validate
        
        Returns:
            AIValidationResult
        """
        self.stats["validated"] += 1
        
        # Build flow path string
        flow_path = self._extract_flow_path(finding)
        code_snippet = finding.location.code_snippet if finding.location else ""
        vuln_type = finding.vulnerability_type.value
        
        # Check cache first
        cached = self.cache.get(code_snippet, vuln_type, flow_path)
        if cached:
            self.stats["cache_hits"] += 1
            cached.finding_id = finding.id
            return cached
        
        # No providers available
        if not self.providers:
            return AIValidationResult(
                finding_id=finding.id,
                is_exploitable=False,
                confidence=0.5,
                explanation="No AI providers configured"
            )
        
        # Apply rate limiting
        await self.rate_limiter.acquire()
        self.stats["api_calls"] += 1
        
        # Build prompt — Phase 6: use vulnerability-specific prompts
        source = finding.metadata.get("source", "unknown")
        sink = finding.metadata.get("sink", "unknown")
        
        try:
            from jsanalyzer.validation.vuln_specific_prompts import build_prompt
            prompt = build_prompt(
                vuln_type=vuln_type,
                source=source,
                sink=sink,
                flow_path=flow_path,
                code_snippet=code_snippet
            )
        except ImportError:
            # Fallback to legacy generic prompt
            prompt = self.EXPLOITABILITY_PROMPT.format(
                vuln_type=vuln_type,
                source=source,
                sink=sink,
                flow_path=flow_path,
                code_snippet=code_snippet
            )
        
        # Try each provider
        last_error = None
        for provider in self.providers:
            try:
                response = await provider.validate(prompt)
                result = AIValidationResult(
                    finding_id=finding.id,
                    is_exploitable=response.get("is_exploitable", False),
                    confidence=float(response.get("confidence", 0.0)),
                    payload=response.get("payload"),
                    explanation=response.get("explanation", ""),
                    ai_provider=provider.__class__.__name__
                )
                
                # Cache the result
                self.cache.set(code_snippet, vuln_type, flow_path, result)
                
                return result
                
            except Exception as e:
                logger.warning(f"AI provider {provider.__class__.__name__} failed: {e}")
                last_error = e
                continue
        
        # All providers failed
        return AIValidationResult(
            finding_id=finding.id,
            is_exploitable=False,
            confidence=0.0,
            explanation=f"All AI providers failed: {last_error}"
        )
    
    def _extract_flow_path(self, finding: Finding) -> str:
        """Extract data flow path from finding metadata."""
        source = finding.metadata.get("source", "")
        sink = finding.metadata.get("sink", "")
        return f"{source} -> {sink}"

    def _blend_confidence(self, finding: Finding, ai_result: AIValidationResult) -> Finding:
        """
        Phase 6: Blend AST engine confidence with AI validation confidence.
        
        Formula: final = 0.4 * ast_score + 0.6 * ai_score
        AI gets higher weight because it does semantic analysis.
        
        If AI says NOT exploitable, significantly reduce confidence.
        If AI says exploitable with high confidence, boost it.
        """
        ast_conf = finding.confidence / 100.0 if finding.confidence > 1 else finding.confidence
        ai_conf = ai_result.confidence
        
        if ai_result.is_exploitable:
            # Boost: weighted blend favoring AI
            blended = 0.4 * ast_conf + 0.6 * ai_conf
            # Ensure minimum of original confidence (don't downgrade confirmed vulns)
            blended = max(blended, ast_conf)
        else:
            # Penalize: AI says not exploitable
            blended = 0.3 * ast_conf + 0.1 * ai_conf
        
        finding.confidence = round(blended * 100, 1)
        finding.metadata['confidence_blend'] = {
            'ast_confidence': round(ast_conf, 3),
            'ai_confidence': round(ai_conf, 3),
            'blended': round(blended, 3),
            'ai_exploitable': ai_result.is_exploitable,
        }
        
        return finding
    
    def get_stats(self) -> Dict[str, Any]:
        """Get validation statistics."""
        return {
            **self.stats,
            "cache_size": self.cache.size,
            "providers": [p.__class__.__name__ for p in self.providers]
        }
    
    def clear_cache(self) -> None:
        """Clear the validation cache."""
        self.cache.clear()
    
    def validate_all(self, findings: List[Finding]) -> List[Finding]:
        """
        Synchronous wrapper for validate_findings.
        
        If no AI providers are configured, returns findings filtered by 
        minimum confidence threshold (Three-Gate validation).
        
        Args:
            findings: List of findings to validate
        
        Returns:
            List of validated findings
        """
        if not self.providers:
            # No AI - use Three-Gate validation only
            # Filter by confidence threshold
            return [f for f in findings if f.confidence >= self.min_confidence * 100]
        
        # Run async validation
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        return loop.run_until_complete(self.validate_findings(findings))


# Convenience function for quick validation
async def validate_with_ai(
    findings: List[Finding],
    groq_key: Optional[str] = None,
    gemini_key: Optional[str] = None,
    gemini_keys: Optional[List[str]] = None,
    openai_key: Optional[str] = None,
    anthropic_key: Optional[str] = None
) -> List[Finding]:
    """
    Validate findings with AI.
    
    Args:
        findings: Findings to validate
        groq_key: Groq API key
        gemini_key: Single Gemini API key (backward compatible)
        gemini_keys: List of Gemini API keys for rotation
        openai_key: OpenAI API key (GPT-4o)
        anthropic_key: Anthropic API key (Claude 3.5)
    
    Returns:
        Validated exploitable findings
    """
    import os
    groq_key = groq_key or os.getenv("GROQ_API_KEY")
    openai_key = openai_key or os.getenv("OPENAI_API_KEY")
    anthropic_key = anthropic_key or os.getenv("ANTHROPIC_API_KEY")
    
    # Collect all Gemini keys
    all_gemini_keys = []
    
    # Single key (backward compatible)
    single_key = gemini_key or os.getenv("GEMINI_API_KEY")
    if single_key:
        all_gemini_keys.append(single_key)
    
    # Provided list of keys
    if gemini_keys:
        all_gemini_keys.extend(gemini_keys)
    
    # Load numbered keys from env
    for i in range(1, 11):
        key = os.getenv(f"GEMINI_API_KEY_{i}")
        if key and key.strip():
            all_gemini_keys.append(key.strip())
    
    # Deduplicate
    seen = set()
    unique_keys = [k for k in all_gemini_keys if k not in seen and not seen.add(k)]
    
    manager = ValidationManager(
        groq_api_key=groq_key,
        gemini_api_key=unique_keys if unique_keys else None,
        openai_api_key=openai_key,
        anthropic_api_key=anthropic_key
    )
    
    return await manager.validate_findings(findings)
