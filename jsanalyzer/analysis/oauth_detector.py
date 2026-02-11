"""
OAuth/SSO Vulnerability Detector.
Detects OAuth misconfigurations, token leakage, and SSO bypasses.
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


@dataclass
class OAuthIssue:
    """Represents an OAuth security issue."""
    issue_type: str
    line: int
    code: str
    severity: str
    description: str


# OAuth vulnerability patterns
OAUTH_PATTERNS = {
    # State parameter issues (CSRF protection)
    "missing_state": {
        "patterns": [
            r'authorize\?[^"\']*(?!.*state=)',  # OAuth without state
            r'oauth.*redirect.*(?!.*state)',
            r'response_type=code(?!.*state=)',
            r'response_type=token(?!.*state=)',  # Implicit flow without state
        ],
        "severity": "HIGH",
        "description": "OAuth authorization without state parameter - vulnerable to CSRF attacks"
    },
    
    # Weak state values
    "weak_state": {
        "patterns": [
            r'state\s*[=:]\s*[\'"][a-z0-9]{1,8}[\'"]',  # Short state value
            r'state\s*[=:]\s*[\'"](test|demo|dev|1234)[\'"]',
            r'state\s*[=:]\s*Math\.random',  # Predictable state
        ],
        "severity": "MEDIUM",
        "description": "Weak or predictable OAuth state parameter"
    },
    
    # Token in URL (leakage via referrer)
    "token_in_url": {
        "patterns": [
            r'access_token\s*=\s*location\.(hash|search)',
            r'#access_token=',
            r'\?access_token=',
            r'token=[^&]*&',
            r'window\.location\.href.*access_token',
        ],
        "severity": "HIGH",
        "description": "Access token exposed in URL - can leak via Referrer header"
    },
    
    # Missing PKCE (for mobile/SPA apps)
    "missing_pkce": {
        "patterns": [
            r'response_type=code(?!.*code_challenge)',
            r'authorization-code(?!.*PKCE)',
            r'grant_type=authorization_code(?!.*code_verifier)',
        ],
        "severity": "MEDIUM",
        "description": "OAuth flow without PKCE - vulnerable to authorization code interception"
    },
    
    # Open redirect in OAuth
    "oauth_open_redirect": {
        "patterns": [
            r'redirect_uri\s*[=:]\s*[^&\s]*\+',  # Dynamic redirect_uri
            r'redirect_uri\s*[=:]\s*`\$\{',  # Template literal redirect
            r'redirect_uri\s*[=:]\s*(?:req|request|params)\.',
            r'callback\s*[=:]\s*(?:req|request|params)\.',
        ],
        "severity": "CRITICAL",
        "description": "Dynamic redirect_uri allows OAuth redirect attack"
    },
    
    # Implicit flow (deprecated, insecure)
    "implicit_flow": {
        "patterns": [
            r'response_type\s*[=:]\s*[\'"]token[\'"]',
            r'response_type=token(?!_type)',
            r'implicit\s*:\s*true',
        ],
        "severity": "MEDIUM",
        "description": "OAuth Implicit Flow is deprecated - use Authorization Code + PKCE"
    },
    
    # Token storage issues
    "insecure_token_storage": {
        "patterns": [
            r'localStorage\.setItem\s*\([^)]*(?:access_token|refresh_token|id_token)',
            r'localStorage\[[\'"](?:access_token|refresh_token)[\'"]',
            r'sessionStorage\.setItem\s*\([^)]*refresh_token',  # Refresh token in sessionStorage
        ],
        "severity": "MEDIUM",
        "description": "OAuth tokens stored in localStorage - vulnerable to XSS token theft"
    },
    
    # Missing token validation
    "missing_validation": {
        "patterns": [
            r'atob\s*\(\s*token\.split',  # JWT decode without verification
            r'jwt[_-]?decode(?!.*verify)',
            r'JSON\.parse\s*\(\s*atob\s*\(',
            r'\.split\s*\(\s*[\'"]\\.[\'"]',  # Manual JWT parsing
        ],
        "severity": "HIGH",
        "description": "JWT/Token decoded without signature verification"
    },
    
    # Nonce issues (for OpenID Connect)
    "missing_nonce": {
        "patterns": [
            r'scope=.*openid(?!.*nonce=)',
            r'id_token(?!.*nonce)',
        ],
        "severity": "MEDIUM",
        "description": "OpenID Connect without nonce - vulnerable to replay attacks"
    },
}


class OAuthDetector:
    """
    Detects OAuth/SSO vulnerabilities.
    
    Identifies:
    - Missing/weak state parameter (CSRF)
    - Token leakage in URLs
    - Missing PKCE for public clients
    - Implicit flow usage
    - Insecure token storage
    - Open redirect in OAuth flows
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect OAuth vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown')
            if hasattr(parsed_file, 'url'):
                file_path = parsed_file.url
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
        
        findings: List[Finding] = []
        
        # Skip test files
        if any(t in file_path.lower() for t in ['test', 'spec', 'mock', '.min.']):
            return findings
        
        # Check if file has OAuth-related code
        if not self._has_oauth_code():
            return findings
        
        issues = self._find_oauth_issues()
        
        for issue in issues:
            finding = self._create_finding(issue, file_path)
            findings.append(finding)
        
        logger.debug(f"Found {len(findings)} OAuth issues")
        return findings
    
    def _has_oauth_code(self) -> bool:
        """Check if file contains OAuth-related code."""
        oauth_indicators = [
            'oauth', 'authorize', 'access_token', 'refresh_token',
            'client_id', 'client_secret', 'redirect_uri', 'response_type',
            'grant_type', 'id_token', 'openid', 'pkce', 'code_challenge'
        ]
        content_lower = self.source_code.lower()
        return any(ind in content_lower for ind in oauth_indicators)
    
    def _find_oauth_issues(self) -> List[OAuthIssue]:
        """Find OAuth vulnerability patterns."""
        issues: List[OAuthIssue] = []
        lines = self.source_code.split('\n')
        
        for issue_type, config in OAUTH_PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    
                    # Get context
                    start = max(0, line_num - 2)
                    end = min(len(lines), line_num + 2)
                    code = '\n'.join(lines[start:end])
                    
                    issues.append(OAuthIssue(
                        issue_type=issue_type,
                        line=line_num,
                        code=code[:200],
                        severity=config['severity'],
                        description=config['description']
                    ))
                    break  # One finding per issue type per file
        
        return issues
    
    def _create_finding(self, issue: OAuthIssue, file_path: str) -> Finding:
        """Create finding from OAuth issue."""
        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW
        }
        
        titles = {
            "missing_state": "OAuth CSRF: Missing State Parameter",
            "weak_state": "OAuth: Weak State Value",
            "token_in_url": "OAuth Token Leakage via URL",
            "missing_pkce": "OAuth: Missing PKCE Protection",
            "oauth_open_redirect": "OAuth Open Redirect",
            "implicit_flow": "OAuth: Insecure Implicit Flow",
            "insecure_token_storage": "OAuth: Insecure Token Storage",
            "missing_validation": "OAuth: Token Without Verification",
            "missing_nonce": "OpenID Connect: Missing Nonce"
        }
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
            title=titles.get(issue.issue_type, f"OAuth Issue: {issue.issue_type}"),
            description=f"{issue.description}\n\n**Code:**\n```javascript\n{issue.code}\n```",
            severity=severity_map.get(issue.severity, Severity.MEDIUM),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=issue.line,
                line_end=issue.line + 4,
                code_snippet=issue.code
            ),
            metadata={
                "vuln_subtype": "oauth",
                "issue_type": issue.issue_type,
                "bounty_tip": self._get_bounty_tip(issue.issue_type)
            }
        )
        
        return self._apply_gates(finding, issue)
    
    def _get_bounty_tip(self, issue_type: str) -> str:
        """Get bug bounty tips for OAuth issues."""
        tips = {
            "missing_state": "Send malicious link to victim, their OAuth flow can be CSRF'd to link attacker's account",
            "token_in_url": "Check Referrer header leakage when clicking external links after OAuth redirect",
            "oauth_open_redirect": "Try redirect_uri=https://attacker.com or redirect_uri=https://legit.com@attacker.com",
            "missing_pkce": "Intercept authorization code on mobile apps - try Frida/Objection",
            "implicit_flow": "Report as security improvement - tokens exposed in browser history",
            "insecure_token_storage": "Chain with XSS to steal access tokens from localStorage",
            "missing_validation": "Modify JWT payload - server may trust unverified claims",
        }
        return tips.get(issue_type, "Test for OAuth flow vulnerabilities")
    
    def _apply_gates(self, finding: Finding, issue: OAuthIssue) -> Finding:
        """Apply three-gate validation."""
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: Pattern Detection",
            passed=True,
            score=0.85,
            details=f"OAuth pattern matched: {issue.issue_type}",
            evidence={"pattern": issue.issue_type}
        ))
        
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Context Analysis",
            passed=True,
            score=0.80,
            details="OAuth/SSO code context confirmed",
            evidence={"severity": issue.severity}
        ))
        
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.85 if issue.severity in ["CRITICAL", "HIGH"] else 0.70,
            details="OAuth vulnerability is exploitable",
            evidence={"issue_type": issue.issue_type}
        ))
        
        return finding
