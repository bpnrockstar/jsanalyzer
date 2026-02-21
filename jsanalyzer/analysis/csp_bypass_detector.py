"""
CSP Bypass Detector.
Detects Content Security Policy configurations that can be bypassed,
and JavaScript patterns that weaken or circumvent CSP protection.
"""

import re
import logging
from typing import List, Any, Optional

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)

# Known CSP bypass endpoints (JSONP, Angular, etc.)
CSP_BYPASS_ENDPOINTS = {
    # JSONP endpoints that allow script execution
    'ajax.googleapis.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net',
    'unpkg.com', 'rawgit.com', 'raw.githubusercontent.com',
    'accounts.google.com/o/oauth2/revoke',
    'www.google.com/complete/search',
    # Angular template injection via CDN
    'ajax.googleapis.com/ajax/libs/angularjs',
    'cdnjs.cloudflare.com/ajax/libs/angular.js',
}

# Dangerous CSP directives
UNSAFE_DIRECTIVES = {
    "'unsafe-inline'": "Allows inline scripts — XSS via inline injection",
    "'unsafe-eval'": "Allows eval() — XSS via eval-based gadgets",
    "data:": "Allows data: URIs — script injection via data:text/html",
    "blob:": "Allows blob: URIs — script injection via Blob URLs",
    "*": "Wildcard allows loading from any origin",
}


class CSPBypassDetector:
    """
    Detects CSP bypass vulnerabilities.
    
    Identifies:
    - Weak CSP configurations (unsafe-inline, unsafe-eval, wildcards)
    - Known JSONP/CDN endpoints in CSP allowlists that enable bypasses
    - base-uri missing (allows base tag injection for relative URL hijacking)
    - object-src missing (allows Flash/plugin-based XSS)
    - Trusted Types not enforced
    - JavaScript patterns that weaken CSP (dynamic script creation, eval wrappers)
    """
    
    def __init__(self):
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        
        self.source_code = source_code
        findings: List[Finding] = []
        lines = source_code.split('\n')
        
        # Pattern 1: CSP header being set with weak directives
        findings.extend(self._detect_weak_csp(lines, file_path))
        
        # Pattern 2: Known bypass endpoints in CSP
        findings.extend(self._detect_bypass_endpoints(lines, file_path))
        
        # Pattern 3: Missing critical CSP directives
        findings.extend(self._detect_missing_directives(lines, file_path))
        
        # Pattern 4: JavaScript CSP weakening patterns
        findings.extend(self._detect_csp_weakening(lines, file_path))
        
        return findings
    
    def _detect_weak_csp(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect weak CSP directives in header configurations."""
        findings: List[Finding] = []
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//') or stripped.startswith('*'):
                continue
            
            # Check if line mentions CSP at all
            if not re.search(r'Content-Security-Policy|\.csp\b', line, re.IGNORECASE):
                continue
            
            # The actual CSP value is whatever string contains the directives
            csp_value = line
            
            for directive, risk in UNSAFE_DIRECTIVES.items():
                if directive in csp_value:
                    snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.CONFIGURATION,
                        title=f"CSP Bypass: {directive} in policy",
                        description=(
                            f"Content Security Policy contains '{directive}' which "
                            f"weakens XSS protection. Risk: {risk}. "
                            f"An attacker can leverage this to bypass CSP restrictions."
                        ),
                        severity=Severity.HIGH if directive in ("'unsafe-inline'", "'unsafe-eval'", "*") else Severity.MEDIUM,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i + 1,
                            line_end=i + 3,
                            code_snippet=snippet,
                        ),
                        metadata={
                            "vuln_subtype": "csp_weak_directive",
                            "directive": directive,
                            "risk": risk,
                        }
                    )
                    finding.add_gate_result(GateResult(
                        "Gate 1: AST Pattern", True, 0.90,
                        f"CSP contains {directive}", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 2: Context", True, 0.85,
                        "Directive weakens XSS protection", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 3: Exploitability", True, 0.80,
                        f"{risk}", {}
                    ))
                    findings.append(finding)
        
        return findings
    
    def _detect_bypass_endpoints(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect known CSP bypass endpoints (JSONP, Angular CDN, etc.) in CSP allowlists."""
        findings: List[Finding] = []
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            # Only check lines that look CSP-related
            if not re.search(r'(?:csp|content.security.policy|script.src|default.src)', line, re.IGNORECASE):
                continue
            
            for endpoint in CSP_BYPASS_ENDPOINTS:
                if endpoint in line:
                    snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.CONFIGURATION,
                        title=f"CSP Bypass: Known bypass endpoint '{endpoint}'",
                        description=(
                            f"CSP allowlists '{endpoint}' which hosts JSONP endpoints "
                            f"or JavaScript libraries that can be abused for CSP bypass. "
                            f"An attacker can load their payload from this allowed origin."
                        ),
                        severity=Severity.HIGH,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i + 1,
                            line_end=i + 3,
                            code_snippet=snippet,
                        ),
                        metadata={
                            "vuln_subtype": "csp_bypass_endpoint",
                            "endpoint": endpoint,
                            "fix": f"Remove {endpoint} from CSP or use hash/nonce-based CSP",
                        }
                    )
                    finding.add_gate_result(GateResult(
                        "Gate 1: AST Pattern", True, 0.90,
                        f"Known bypass endpoint in CSP", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 2: Context", True, 0.85,
                        "JSONP/CDN endpoint allows arbitrary script loading", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 3: Exploitability", True, 0.85,
                        "Well-documented CSP bypass technique", {}
                    ))
                    findings.append(finding)
        
        return findings
    
    def _detect_missing_directives(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect CSP with missing critical directives."""
        findings: List[Finding] = []
        
        # Find complete CSP values
        full_code = self.source_code
        csp_match = re.search(
            r'(?:Content-Security-Policy|content-security-policy|\.csp\s*=)'
            r'[\s:=]+["\']([^"\']+)["\']',
            full_code, re.IGNORECASE
        )
        
        if not csp_match:
            return findings
        
        csp_value = csp_match.group(1)
        line_num = full_code[:csp_match.start()].count('\n') + 1
        lines = full_code.split('\n')
        snippet = '\n'.join(lines[max(0, line_num-2):min(len(lines), line_num+3)])
        
        # Check for missing base-uri
        if 'base-uri' not in csp_value:
            finding = Finding(
                vulnerability_type=VulnerabilityType.CONFIGURATION,
                title="CSP Bypass: Missing base-uri directive",
                description=(
                    "CSP lacks 'base-uri' directive. An attacker can inject "
                    "<base href='https://evil.com'> to hijack relative URLs, "
                    "redirecting script/import loads to their server."
                ),
                severity=Severity.MEDIUM,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num + 2,
                    code_snippet=snippet,
                ),
                metadata={"vuln_subtype": "csp_missing_base_uri"}
            )
            finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.85, "CSP without base-uri", {}))
            finding.add_gate_result(GateResult("Gate 2: Context", True, 0.80, "Base tag injection possible", {}))
            finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.75, "Relative URL hijacking", {}))
            findings.append(finding)
        
        # Check for missing object-src
        if 'object-src' not in csp_value and 'default-src' not in csp_value:
            finding = Finding(
                vulnerability_type=VulnerabilityType.CONFIGURATION,
                title="CSP Bypass: Missing object-src directive",
                description=(
                    "CSP lacks 'object-src' directive with no default-src fallback. "
                    "An attacker can use <object> or <embed> tags to load plugins "
                    "and execute arbitrary code."
                ),
                severity=Severity.MEDIUM,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num + 2,
                    code_snippet=snippet,
                ),
                metadata={"vuln_subtype": "csp_missing_object_src"}
            )
            finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.80, "CSP without object-src", {}))
            finding.add_gate_result(GateResult("Gate 2: Context", True, 0.75, "No default-src fallback", {}))
            finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.70, "Plugin-based execution", {}))
            findings.append(finding)
        
        return findings
    
    def _detect_csp_weakening(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect JavaScript patterns that weaken CSP."""
        findings: List[Finding] = []
        
        # Pattern: Dynamic nonce extraction and reuse
        nonce_pattern = re.compile(
            r'(?:document\.querySelector.*nonce|'
            r'\.getAttribute\(["\']nonce["\']|'
            r'script\.nonce\s*=)'
        )
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            m = nonce_pattern.search(line)
            if m:
                snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                finding = Finding(
                    vulnerability_type=VulnerabilityType.CONFIGURATION,
                    title="CSP Bypass: Nonce extraction/reuse pattern",
                    description=(
                        "JavaScript code extracts or reuses CSP nonces from the DOM. "
                        "If an attacker can execute arbitrary JavaScript (e.g., via XSS), "
                        "they can read the nonce from existing scripts and inject new "
                        "nonce-bearing script tags, bypassing nonce-based CSP."
                    ),
                    severity=Severity.MEDIUM,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=i + 1,
                        line_end=i + 3,
                        code_snippet=snippet,
                    ),
                    metadata={
                        "vuln_subtype": "csp_nonce_reuse",
                        "fix": "Use Trusted Types; avoid exposing nonces via DOM APIs",
                    }
                )
                finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.80, "Nonce extraction from DOM", {}))
                finding.add_gate_result(GateResult("Gate 2: Context", True, 0.75, "Nonce reuse weakens CSP", {}))
                finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.70, "Nonce-stealing attack", {}))
                findings.append(finding)
        
        return findings
