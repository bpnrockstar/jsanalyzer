"""
Consolidated Rule Registry.

Single source of truth for all detection rules. Replaces scattered
hardcoded patterns and YAML-embedded rules across individual detectors.

Each rule is defined once with:
- ID, name, vuln type
- Pattern (regex or AST node type)
- Severity, confidence
- CWE/OWASP mappings
- Remediation guidance

Detectors query this registry instead of maintaining their own rule sets.
"""

import re
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Pattern
from enum import Enum

from jsanalyzer.core.finding import VulnerabilityType, Severity

logger = logging.getLogger(__name__)


@dataclass
class DetectionRule:
    """A single detection rule."""
    rule_id: str
    name: str
    vuln_type: VulnerabilityType
    severity: Severity
    description: str
    pattern: Optional[str] = None          # Regex pattern (if regex-based)
    compiled_pattern: Optional[Pattern] = field(default=None, repr=False)
    ast_node_type: Optional[str] = None    # AST node type (if AST-based)
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    remediation: str = ""
    confidence: float = 0.8
    tags: Set[str] = field(default_factory=set)
    enabled: bool = True
    
    def __post_init__(self):
        if self.pattern and not self.compiled_pattern:
            try:
                self.compiled_pattern = re.compile(self.pattern, re.IGNORECASE)
            except re.error as e:
                logger.warning(f"Invalid regex for rule {self.rule_id}: {e}")
                self.compiled_pattern = None


class RuleRegistry:
    """
    Central registry of all detection rules.
    
    Usage:
        registry = RuleRegistry.default()
        xss_rules = registry.get_rules_for_type(VulnerabilityType.DOM_XSS)
        rule = registry.get_rule("XSS-001")
    """
    
    def __init__(self):
        self._rules: Dict[str, DetectionRule] = {}
        self._by_type: Dict[VulnerabilityType, List[DetectionRule]] = {}
        self._by_tag: Dict[str, List[DetectionRule]] = {}
    
    def register(self, rule: DetectionRule):
        """Register a detection rule."""
        self._rules[rule.rule_id] = rule
        
        # Index by type
        if rule.vuln_type not in self._by_type:
            self._by_type[rule.vuln_type] = []
        self._by_type[rule.vuln_type].append(rule)
        
        # Index by tags
        for tag in rule.tags:
            if tag not in self._by_tag:
                self._by_tag[tag] = []
            self._by_tag[tag].append(rule)
    
    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        """Get a rule by ID."""
        return self._rules.get(rule_id)
    
    def get_rules_for_type(self, vuln_type: VulnerabilityType) -> List[DetectionRule]:
        """Get all rules for a vulnerability type."""
        return self._by_type.get(vuln_type, [])
    
    def get_rules_by_tag(self, tag: str) -> List[DetectionRule]:
        """Get all rules with a specific tag."""
        return self._by_tag.get(tag, [])
    
    def get_enabled_rules(self) -> List[DetectionRule]:
        """Get all enabled rules."""
        return [r for r in self._rules.values() if r.enabled]
    
    @property
    def count(self) -> int:
        return len(self._rules)
    
    @classmethod
    def default(cls) -> "RuleRegistry":
        """Create registry with all default rules."""
        reg = cls()
        
        # ── XSS Rules ──────────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="XSS-001", name="innerHTML sink",
            vuln_type=VulnerabilityType.DOM_XSS, severity=Severity.HIGH,
            description="User input flows into innerHTML",
            pattern=r'\.innerHTML\s*=', cwe="CWE-79", owasp="A7:2017",
            remediation="Use textContent or DOMPurify.sanitize()",
            tags={"xss", "dom", "client-side"},
        ))
        reg.register(DetectionRule(
            rule_id="XSS-002", name="document.write sink",
            vuln_type=VulnerabilityType.DOM_XSS, severity=Severity.HIGH,
            description="User input flows into document.write",
            pattern=r'document\.write(?:ln)?\s*\(', cwe="CWE-79",
            remediation="Use DOM manipulation methods instead",
            tags={"xss", "dom", "client-side"},
        ))
        reg.register(DetectionRule(
            rule_id="XSS-003", name="eval sink",
            vuln_type=VulnerabilityType.DOM_XSS, severity=Severity.CRITICAL,
            description="User input flows into eval()",
            pattern=r'\beval\s*\(', cwe="CWE-95",
            remediation="Use JSON.parse() or Function constructor alternatives",
            tags={"xss", "code-injection"},
        ))
        
        # ── Injection Rules ────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="SQLI-001", name="SQL string concatenation",
            vuln_type=VulnerabilityType.SQL_INJECTION, severity=Severity.CRITICAL,
            description="SQL query built via string concatenation with user input",
            pattern=r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*\+\s*(?:req\.|params\.|query\.|body\.)',
            cwe="CWE-89", owasp="A1:2017",
            remediation="Use parameterized queries or ORM",
            tags={"injection", "server-side", "database"},
        ))
        reg.register(DetectionRule(
            rule_id="CMDI-001", name="Command injection",
            vuln_type=VulnerabilityType.COMMAND_INJECTION, severity=Severity.CRITICAL,
            description="User input in shell command execution",
            pattern=r'(?:exec|spawn|execSync|spawnSync)\s*\(.*(?:req\.|params\.|body\.)',
            cwe="CWE-78",
            remediation="Use execFile() with argument arrays, never shell strings",
            tags={"injection", "server-side", "rce"},
        ))
        
        # ── SSRF Rules ─────────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="SSRF-001", name="SSRF via fetch/axios",
            vuln_type=VulnerabilityType.SSRF, severity=Severity.HIGH,
            description="Server-side HTTP request with user-controlled URL",
            pattern=r'(?:fetch|axios|request|http\.(?:get|request))\s*\(.*(?:req\.|params\.|body\.)',
            cwe="CWE-918",
            remediation="Validate URLs against allowlist; block internal IPs",
            tags={"ssrf", "server-side"},
        ))
        
        # ── Auth Rules ─────────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="AUTH-001", name="Client-side auth bypass",
            vuln_type=VulnerabilityType.AUTH_BYPASS, severity=Severity.HIGH,
            description="Authentication check in client-side JavaScript only",
            pattern=r'(?:isAdmin|isAuthenticated|hasPermission)\s*(?:=|===?)\s*(?:true|false)',
            cwe="CWE-287",
            remediation="Enforce authorization on the server; never trust client-side checks",
            tags={"auth", "client-side"},
        ))
        
        # ── CSP Rules ──────────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="CSP-001", name="unsafe-inline CSP",
            vuln_type=VulnerabilityType.CONFIGURATION, severity=Severity.HIGH,
            description="CSP allows inline script execution",
            pattern=r"unsafe-inline", cwe="CWE-1021",
            remediation="Use nonce-based or hash-based CSP instead",
            tags={"csp", "configuration"},
        ))
        
        # ── Secrets Rules ──────────────────────────────────────
        reg.register(DetectionRule(
            rule_id="SEC-001", name="Hardcoded API key",
            vuln_type=VulnerabilityType.SECRETS, severity=Severity.HIGH,
            description="API key or secret hardcoded in source",
            pattern=r'(?:api[_-]?key|secret|token|password)\s*[:=]\s*["\'][a-zA-Z0-9+/=]{16,}["\']',
            cwe="CWE-798",
            remediation="Use environment variables or secret management service",
            tags={"secrets", "credentials"},
        ))
        
        logger.debug(f"Rule registry initialized with {reg.count} rules")
        return reg


# Module-level singleton
_default_registry: Optional[RuleRegistry] = None

def get_default_registry() -> RuleRegistry:
    """Get the default rule registry (singleton)."""
    global _default_registry
    if _default_registry is None:
        _default_registry = RuleRegistry.default()
    return _default_registry
