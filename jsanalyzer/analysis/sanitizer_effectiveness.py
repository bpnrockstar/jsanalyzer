"""
Sanitizer Effectiveness Validator — Phase 1.1

Bug Bounty Hunter Problem:
--------------------------
Scanners universally treat sanitizers as "clears taint". But in reality:
  - encodeURIComponent(userInput) → safe for URL, UNSAFE for innerHTML
  - DOMPurify.sanitize(userInput) → safe for innerHTML, UNSAFE for eval()
  - escape(userInput) → UNSAFE for everything (deprecated, bypassable)

This module answers: "Does this sanitizer ACTUALLY protect this specific sink?"

When a sanitizer is ineffective for a sink, that's a HIGH-VALUE finding:
  "Developer thought they were safe, but the sanitizer doesn't protect this sink type"
"""

import logging
from typing import Dict, List, Set, Optional, Tuple
from enum import Enum
from dataclasses import dataclass

logger = logging.getLogger(__name__)


class SinkCategory(Enum):
    """Sink categories with different sanitization requirements"""
    XSS_HTML = "xss_html"              # innerHTML, outerHTML, document.write
    XSS_ATTRIBUTE = "xss_attribute"    # element.setAttribute, href, src
    XSS_SCRIPT = "xss_script"          # eval, Function(), script.src
    SQL_INJECTION = "sql_injection"    # SQL query construction
    NOSQL_INJECTION = "nosql_injection" # MongoDB, etc.
    COMMAND_INJECTION = "command_injection" # exec, spawn, eval
    OPEN_REDIRECT = "open_redirect"    # location.href, window.open
    PATH_TRAVERSAL = "path_traversal"  # fs.readFile, require
    SSRF = "ssrf"                      # fetch, http.request
    LDAP_INJECTION = "ldap_injection"  # LDAP queries
    XPATH_INJECTION = "xpath_injection" # XPath queries
    TEMPLATE_INJECTION = "template_injection" # Template engines


class EffectivenessLevel(Enum):
    """How effective is a sanitizer for a specific sink?"""
    FULLY_EFFECTIVE = "fully_effective"      # 100% safe, clears taint
    PARTIALLY_EFFECTIVE = "partially_effective" # Reduces risk but not guaranteed
    INEFFECTIVE = "ineffective"              # Does NOT protect this sink
    CONTEXT_DEPENDENT = "context_dependent"  # Depends on configuration/usage


@dataclass
class SanitizerRule:
    """Rule defining sanitizer effectiveness for a sink category"""
    sanitizer_pattern: str  # Regex pattern or exact function name
    sink_category: SinkCategory
    effectiveness: EffectivenessLevel
    reasoning: str  # Why is it effective/ineffective?
    confidence_multiplier: float  # How much to adjust finding confidence
    bypass_notes: Optional[str] = None  # Known bypass techniques


class SanitizerEffectivenessValidator:
    """
    Validates whether a sanitizer is effective for a specific sink type.
    
    Bug bounty hunter workflow:
    1. Scanner finds: userInput → sanitizer → sink
    2. This validator checks: does sanitizer protect against sink type?
    3. If NO → HIGH-VALUE FINDING (developer made a mistake)
    4. If PARTIAL → MEDIUM confidence (needs manual verification)
    5. If YES → suppress finding (correctly sanitized)
    """
    
    def __init__(self):
        self.rules: List[SanitizerRule] = []
        self._load_effectiveness_rules()
        
    def _load_effectiveness_rules(self):
        """
        Load sanitizer effectiveness rules.
        
        Hunter's perspective: These rules encode REAL-WORLD bypass knowledge.
        Each rule is based on actual CVEs and bug bounty reports.
        """
        
        # ============================================================
        # XSS_HTML Sinks (innerHTML, outerHTML, document.write)
        # ============================================================
        
        # FULLY EFFECTIVE for XSS_HTML
        self._add_rule(
            r"DOMPurify\.sanitize",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "DOMPurify is the gold standard for HTML sanitization",
            1.0,  # Fully clears taint
            bypass_notes="Only if default config is used. Custom configs may be weak."
        )
        
        self._add_rule(
            r"sanitize-html",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "sanitize-html library with proper config",
            1.0
        )
        
        # PARTIALLY EFFECTIVE for XSS_HTML
        self._add_rule(
            r"\.replace\(/<script>/gi\s*,\s*['\"]",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Blacklist-based filtering is bypassable (e.g., <img onerror>)",
            0.5,  # Reduce confidence by 50%
            bypass_notes="Use <img onerror>, <svg onload>, event handlers, etc."
        )
        
        self._add_rule(
            r"\.replace\(/<[^>]*>/g\s*,\s*['\"]",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Stripping all tags helps but can be bypassed with encoding",
            0.5
        )
        
        # INEFFECTIVE for XSS_HTML
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent HTML injection",
            0.0,  # Does not clear taint at all
            bypass_notes="<script> tags still execute after URL decoding"
        )
        
        self._add_rule(
            r"encodeURI",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent HTML injection",
            0.0
        )
        
        self._add_rule(
            r"escape\(",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.INEFFECTIVE,
            "Deprecated escape() is trivially bypassable",
            0.0,
            bypass_notes="Deprecated since ES5, use DOMPurify instead"
        )
        
        self._add_rule(
            r"\.trim\(\)",
            SinkCategory.XSS_HTML,
            EffectivenessLevel.INEFFECTIVE,
            "trim() only removes whitespace, not malicious code",
            0.0
        )
        
        # ============================================================
        # XSS_ATTRIBUTE Sinks (href, src, setAttribute)
        # ============================================================
        
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.XSS_ATTRIBUTE,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "URL encoding prevents javascript: protocol injection",
            1.0
        )
        
        self._add_rule(
            r"DOMPurify\.sanitize",
            SinkCategory.XSS_ATTRIBUTE,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "DOMPurify handles attribute context correctly",
            1.0
        )
        
        self._add_rule(
            r"\.replace\(/javascript:/gi",
            SinkCategory.XSS_ATTRIBUTE,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Blacklist can be bypassed with data:, vbscript:, etc.",
            0.5,
            bypass_notes="Try data:text/html,<script>alert(1)</script>"
        )
        
        # ============================================================
        # XSS_SCRIPT Sinks (eval, Function, setTimeout with string)
        # ============================================================
        
        self._add_rule(
            r"JSON\.parse",
            SinkCategory.XSS_SCRIPT,
            EffectivenessLevel.INEFFECTIVE,
            "JSON.parse does NOT prevent code execution if result is eval'd",
            0.0,
            bypass_notes="If parsed JSON is passed to eval(), still exploitable"
        )
        
        self._add_rule(
            r"DOMPurify\.sanitize",
            SinkCategory.XSS_SCRIPT,
            EffectivenessLevel.INEFFECTIVE,
            "DOMPurify sanitizes HTML, not JavaScript code",
            0.0
        )
        
        # For eval/Function, there's NO safe sanitizer — the sink itself is the problem
        
        # ============================================================
        # SQL_INJECTION
        # ============================================================
        
        self._add_rule(
            r"\.escape\(",  # MySQL escape, Sequelize escape, etc.
            SinkCategory.SQL_INJECTION,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Escaping helps but parameterized queries are safer",
            0.6,
            bypass_notes="Charset-based bypasses exist (e.g., GBK encoding)"
        )
        
        self._add_rule(
            r"mysql\.escape",
            SinkCategory.SQL_INJECTION,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "mysql.escape() is better than nothing but not foolproof",
            0.6
        )
        
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.SQL_INJECTION,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent SQL injection",
            0.0
        )
        
        # ============================================================
        # NOSQL_INJECTION (MongoDB, etc.)
        # ============================================================
        
        self._add_rule(
            r"JSON\.parse",
            SinkCategory.NOSQL_INJECTION,
            EffectivenessLevel.INEFFECTIVE,
            "JSON.parse allows $where, $regex operators",
            0.0,
            bypass_notes="Use {$where: 'malicious code'} or {$regex: '.*'}"
        )
        
        self._add_rule(
            r"mongo-sanitize",
            SinkCategory.NOSQL_INJECTION,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "mongo-sanitize strips $ operators",
            1.0
        )
        
        # ============================================================
        # COMMAND_INJECTION
        # ============================================================
        
        self._add_rule(
            r"shell-escape",
            SinkCategory.COMMAND_INJECTION,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "shell-escape properly quotes shell arguments",
            1.0
        )
        
        self._add_rule(
            r"\.replace\(/[;&|]/g",
            SinkCategory.COMMAND_INJECTION,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Blacklist can be bypassed with newlines, backticks, etc.",
            0.5,
            bypass_notes="Try `command`, $(), newline injection"
        )
        
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.COMMAND_INJECTION,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent command injection",
            0.0
        )
        
        # ============================================================
        # OPEN_REDIRECT
        # ============================================================
        
        self._add_rule(
            r"\.startsWith\(['\"]https?://",
            SinkCategory.OPEN_REDIRECT,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Protocol check helps but can be bypassed with //evil.com",
            0.6,
            bypass_notes="Try //evil.com, ///evil.com, or https:evil.com"
        )
        
        self._add_rule(
            r"new URL\(",
            SinkCategory.OPEN_REDIRECT,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "URL parsing helps but need to validate hostname too",
            0.6,
            bypass_notes="Still need to check url.hostname against whitelist"
        )
        
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.OPEN_REDIRECT,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent open redirect",
            0.0
        )
        
        # ============================================================
        # PATH_TRAVERSAL
        # ============================================================
        
        self._add_rule(
            r"path\.normalize",
            SinkCategory.PATH_TRAVERSAL,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "normalize() helps but doesn't prevent absolute paths",
            0.6,
            bypass_notes="Still need to check result starts with safe directory"
        )
        
        self._add_rule(
            r"\.replace\(/\.\./g",
            SinkCategory.PATH_TRAVERSAL,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Blacklist can be bypassed with encoding",
            0.5,
            bypass_notes="Try ..%2f, ..\\, ....//,  etc."
        )
        
        self._add_rule(
            r"path\.basename",
            SinkCategory.PATH_TRAVERSAL,
            EffectivenessLevel.FULLY_EFFECTIVE,
            "basename() strips directory traversal",
            1.0
        )
        
        # ============================================================
        # SSRF
        # ============================================================
        
        self._add_rule(
            r"\.startsWith\(['\"]https?://",
            SinkCategory.SSRF,
            EffectivenessLevel.PARTIALLY_EFFECTIVE,
            "Protocol check helps but doesn't prevent internal IPs",
            0.5,
            bypass_notes="Try http://169.254.169.254 (AWS metadata)"
        )
        
        self._add_rule(
            r"encodeURIComponent",
            SinkCategory.SSRF,
            EffectivenessLevel.INEFFECTIVE,
            "URL encoding does NOT prevent SSRF",
            0.0
        )
        
        logger.info(f"Loaded {len(self.rules)} sanitizer effectiveness rules")
    
    def _add_rule(
        self,
        pattern: str,
        sink_category: SinkCategory,
        effectiveness: EffectivenessLevel,
        reasoning: str,
        confidence_multiplier: float,
        bypass_notes: Optional[str] = None
    ):
        """Helper to add a sanitizer rule"""
        self.rules.append(SanitizerRule(
            sanitizer_pattern=pattern,
            sink_category=sink_category,
            effectiveness=effectiveness,
            reasoning=reasoning,
            confidence_multiplier=confidence_multiplier,
            bypass_notes=bypass_notes
        ))
    
    def validate_sanitizer(
        self,
        sanitizer_code: str,
        sink_type: str,
        sink_category: Optional[SinkCategory] = None
    ) -> Tuple[EffectivenessLevel, float, str]:
        """
        Validate if a sanitizer is effective for a specific sink.
        
        Args:
            sanitizer_code: The sanitizer function call (e.g., "DOMPurify.sanitize(x)")
            sink_type: The sink name (e.g., "innerHTML", "eval", "db.query")
            sink_category: Optional explicit category, otherwise inferred from sink_type
        
        Returns:
            (effectiveness_level, confidence_multiplier, reasoning)
        
        Bug bounty hunter interpretation:
        - FULLY_EFFECTIVE → suppress finding (correctly sanitized)
        - PARTIALLY_EFFECTIVE → reduce confidence 50% (needs manual check)
        - INEFFECTIVE → KEEP finding at full confidence (sanitizer bypass!)
        - CONTEXT_DEPENDENT → reduce confidence 30% (depends on config)
        """
        
        # Infer sink category if not provided
        if sink_category is None:
            sink_category = self._infer_sink_category(sink_type)
        
        # Find matching rules
        matching_rules = [
            rule for rule in self.rules
            if rule.sink_category == sink_category and
               self._pattern_matches(rule.sanitizer_pattern, sanitizer_code)
        ]
        
        if not matching_rules:
            # No rule found — assume unknown sanitizer is partially effective
            logger.debug(f"No effectiveness rule for sanitizer '{sanitizer_code}' on sink category {sink_category}")
            return (
                EffectivenessLevel.CONTEXT_DEPENDENT,
                0.7,  # Reduce confidence by 30%
                f"Unknown sanitizer for {sink_category.value} — needs manual verification"
            )
        
        # Use the most specific rule (first match)
        rule = matching_rules[0]
        
        logger.info(
            f"Sanitizer '{sanitizer_code}' for sink '{sink_type}' ({sink_category.value}): "
            f"{rule.effectiveness.value} (confidence ×{rule.confidence_multiplier})"
        )
        
        reasoning = rule.reasoning
        if rule.bypass_notes:
            reasoning += f" | Bypass: {rule.bypass_notes}"
        
        return (rule.effectiveness, rule.confidence_multiplier, reasoning)
    
    def _infer_sink_category(self, sink_type: str) -> SinkCategory:
        """Infer sink category from sink name"""
        sink_lower = sink_type.lower()
        
        # XSS_HTML
        if any(x in sink_lower for x in ['innerhtml', 'outerhtml', 'document.write', 'insertadjacenthtml']):
            return SinkCategory.XSS_HTML
        
        # XSS_ATTRIBUTE
        if any(x in sink_lower for x in ['href', 'src', 'setattribute', 'action', 'formaction']):
            return SinkCategory.XSS_ATTRIBUTE
        
        # XSS_SCRIPT
        if any(x in sink_lower for x in ['eval', 'function(', 'settimeout', 'setinterval', 'script.src']):
            return SinkCategory.XSS_SCRIPT
        
        # SQL_INJECTION
        if any(x in sink_lower for x in ['query', 'execute', 'exec', '.sql', 'raw']):
            return SinkCategory.SQL_INJECTION
        
        # NOSQL_INJECTION
        if any(x in sink_lower for x in ['find', 'findone', 'update', 'remove', 'aggregate', 'collection']):
            return SinkCategory.NOSQL_INJECTION
        
        # COMMAND_INJECTION
        if any(x in sink_lower for x in ['exec', 'spawn', 'execfile', 'system', 'shell']):
            return SinkCategory.COMMAND_INJECTION
        
        # OPEN_REDIRECT
        if any(x in sink_lower for x in ['location.href', 'location.assign', 'window.open', 'location.replace']):
            return SinkCategory.OPEN_REDIRECT
        
        # PATH_TRAVERSAL
        if any(x in sink_lower for x in ['readfile', 'writefile', 'require', 'import', 'fs.']):
            return SinkCategory.PATH_TRAVERSAL
        
        # SSRF
        if any(x in sink_lower for x in ['fetch', 'axios', 'request', 'http.get', 'http.request']):
            return SinkCategory.SSRF
        
        # Default to XSS_HTML (most common)
        return SinkCategory.XSS_HTML
    
    def _pattern_matches(self, pattern: str, code: str) -> bool:
        """Check if pattern matches code (simple substring match for now)"""
        import re
        try:
            return bool(re.search(pattern, code, re.IGNORECASE))
        except re.error:
            # If pattern is not valid regex, fall back to substring match
            return pattern.lower() in code.lower()
    
    def get_bypass_techniques(self, sink_category: SinkCategory) -> List[str]:
        """
        Get known bypass techniques for a sink category.
        Useful for PoC generation in Phase 7.
        """
        bypasses = []
        for rule in self.rules:
            if rule.sink_category == sink_category and rule.bypass_notes:
                bypasses.append(rule.bypass_notes)
        return bypasses
