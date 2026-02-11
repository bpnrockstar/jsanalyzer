"""
Validation module implementing Three-Gate Validation system.

Components:
- ThreeGateValidator: Core validation gates
- ContextValidator: Test/comment/dead code detection
- AIValidator: Simple AI validation (legacy)
- ValidationManager: Full AI validation with rate limiting and caching
- ActiveVerifier: Active verification of secrets and endpoints (--verify flag)
"""

from jsanalyzer.validation.gates import ThreeGateValidator
from jsanalyzer.validation.context import ContextValidator

from jsanalyzer.validation.ai_validation_manager import (
    ValidationManager,
    AIValidationResult,
    RateLimiter,
    ValidationCache,
    GroqProvider,
    GeminiProvider,
    OpenAIProvider,
    AnthropicProvider,
    validate_with_ai
)
from jsanalyzer.validation.verifier import (
    ActiveVerifier,
    VerificationStatus,
    VerificationResult,
    SecretVerificationResult,
    EndpointVerificationResult,
    SecretValidator,
    verify_google_api_key,
    verify_slack_webhook,
    ping_endpoint,
    add_verification_badge
)

__all__ = [
    # Three-Gate Validation
    "ThreeGateValidator",
    "ContextValidator",

    "ValidationManager",
    "AIValidationResult",
    "RateLimiter",
    "ValidationCache",
    "GroqProvider",
    "GeminiProvider",
    "OpenAIProvider",
    "AnthropicProvider",
    "validate_with_ai",
    # Active Verification
    "ActiveVerifier",
    "VerificationStatus",
    "VerificationResult",
    "SecretVerificationResult",
    "EndpointVerificationResult",
    "SecretValidator",
    "verify_google_api_key",
    "verify_slack_webhook",
    "ping_endpoint",
    "add_verification_badge"
]
