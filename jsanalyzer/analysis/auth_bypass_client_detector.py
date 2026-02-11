"""
Client-Side Authorization Bypass Detector.

Detects when authorization/access control is implemented in frontend JavaScript
instead of backend - a common source of $1,000-$10,000+ bounties.

Patterns detected:
1. Role checks in JS (if user.role === 'admin')
2. Permission checks client-side
3. Hidden UI elements based on role
4. Feature gates in frontend
5. Admin route protection in React/Vue/Angular routers
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


@dataclass
class AuthBypassIssue:
    """Represents a client-side auth bypass vulnerability."""
    issue_type: str
    line: int
    code: str
    severity: str
    role_found: Optional[str] = None
    route_found: Optional[str] = None


class ClientAuthBypassDetector:
    """
    Detects client-side authorization bypass vulnerabilities.
    
    HIGH VALUE for bug bounties because:
    - Authorization should ALWAYS be server-side
    - Client-side checks can be bypassed with browser devtools
    - Often leads to privilege escalation
    - Common in SPAs (React, Vue, Angular)
    """
    
    # Role/permission patterns in client-side code
    ROLE_PATTERNS = {
        "role_check": {
            "patterns": [
                r'(?:user|currentUser|auth|session)\.(?:role|roles)\s*===?\s*[\'"](\w+)[\'"]',
                r'(?:user|currentUser|auth|session)\.(?:isAdmin|is_admin|isSuper|isModerator)',
                r'(?:user|currentUser|auth|session)\.(?:permissions|perms)\s*\.(?:includes|has|contains)',
                r'hasRole\s*\(\s*[\'"](\w+)[\'"]',
                r'checkRole\s*\(\s*[\'"](\w+)[\'"]',
                r'userRole\s*===?\s*[\'"](\w+)[\'"]',
                r'role\s*===?\s*[\'"](admin|superadmin|moderator|manager|staff)[\'"]',
            ],
            "severity": "CRITICAL",
            "description": "Role-based access control implemented in client-side JavaScript"
        },
        "permission_check": {
            "patterns": [
                r'can(?:Access|Edit|Delete|Create|Manage|View)\s*\(',
                r'hasPermission\s*\(\s*[\'"](\w+)[\'"]',
                r'checkPermission\s*\(\s*[\'"](\w+)[\'"]',
                r'permissions\s*\[\s*[\'"](\w+)[\'"]\s*\]',
                r'isAuthorized\s*\(',
                r'authorize\s*\([^)]*[\'"](\w+)[\'"]',
            ],
            "severity": "HIGH",
            "description": "Permission checks performed client-side"
        },
        "admin_route_guard": {
            "patterns": [
                # React Router
                r'<(?:Route|PrivateRoute|ProtectedRoute)[^>]*path\s*=\s*[\'"]([/\w-]*admin[/\w-]*)[\'"]',
                r'<(?:Route|PrivateRoute|ProtectedRoute)[^>]*(?:admin|dashboard|manage)',
                # Vue Router
                r'path:\s*[\'"](/admin[/\w-]*)[\'"]',
                r'meta:\s*\{[^}]*requiresAdmin:\s*true',
                r'meta:\s*\{[^}]*role:\s*[\'"]admin[\'"]',
                # Angular
                r'canActivate:\s*\[\s*\w*(?:Admin|Auth|Role)Guard',
                r'path:\s*[\'"]admin[\'"].*canActivate',
            ],
            "severity": "HIGH",
            "description": "Admin route protected only by client-side guard"
        },
        "hidden_element": {
            "patterns": [
                r'\{\s*(?:user|currentUser)\.(?:isAdmin|role)\s*&&\s*<',  # JSX conditional
                r'v-if\s*=\s*[\'"](?:user|currentUser)\.(?:isAdmin|role)',  # Vue
                r'\*ngIf\s*=\s*[\'"](?:user|currentUser)\.(?:isAdmin|role)',  # Angular
                r'(?:display|visibility)\s*:\s*(?:user|auth)\.(?:isAdmin|role)',
                r'\.(?:hide|show)\s*\([^)]*(?:isAdmin|role)',
                r'style\s*=\s*\{[^}]*(?:display|visibility)[^}]*(?:isAdmin|role)',
            ],
            "severity": "MEDIUM",
            "description": "UI elements hidden based on client-side role check"
        },
        "feature_flag": {
            "patterns": [
                r'(?:feature|flag|toggle)[sS]?\s*\.\s*(\w+)\s*(?:===?\s*true|\?\?)',
                r'isFeatureEnabled\s*\(\s*[\'"](\w+)[\'"]',
                r'checkFeature\s*\(\s*[\'"](\w+)[\'"]',
                r'(?:FEATURE_|FLAG_|ENABLE_)([A-Z_]+)\s*(?:===?\s*true|\?\?)',
                r'launchDarkly|split\.io|optimizely|unleash',  # Feature flag services
            ],
            "severity": "MEDIUM",
            "description": "Feature flags checked client-side (may expose hidden features)"
        },
        "premium_check": {
            "patterns": [
                r'(?:user|subscription|account)\.(?:isPremium|isPro|isEnterprise|tier|plan)',
                r'(?:subscription|plan)\s*===?\s*[\'"](premium|pro|enterprise|paid)[\'"]',
                r'hasPremium|hasProAccess|isSubscribed',
                r'checkSubscription\s*\(',
                r'validateLicense\s*\(',
            ],
            "severity": "HIGH",
            "description": "Premium/subscription check in client-side code"
        },
    }
    
    # Dangerous patterns where bypass would have high impact
    HIGH_IMPACT_CONTEXTS = [
        r'delete', r'remove', r'update', r'edit', r'create', r'modify',
        r'admin', r'manage', r'settings', r'config', r'billing',
        r'payment', r'transfer', r'withdraw', r'send', r'export',
        r'api/admin', r'/admin/', r'dashboard', r'panel',
    ]
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect client-side authorization bypass vulnerabilities."""
        # Handle ParsedFile or string
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
        
        issues = self._find_auth_bypass_issues(file_path)
        return [self._create_finding(issue, file_path) for issue in issues]
    
    def _find_auth_bypass_issues(self, file_path: str) -> List[AuthBypassIssue]:
        """Find all client-side auth bypass issues."""
        issues: List[AuthBypassIssue] = []
        lines = self.source_code.split('\n')
        seen_lines = set()
        
        for issue_type, config in self.ROLE_PATTERNS.items():
            for pattern in config["patterns"]:
                try:
                    for match in re.finditer(pattern, self.source_code, re.IGNORECASE | re.MULTILINE):
                        line_num = self.source_code[:match.start()].count('\n') + 1
                        
                        # Deduplicate
                        key = f"{issue_type}:{line_num}"
                        if key in seen_lines:
                            continue
                        seen_lines.add(key)
                        
                        # Get code context
                        start = max(0, line_num - 2)
                        end = min(len(lines), line_num + 3)
                        code_context = '\n'.join(lines[start:end])
                        
                        # Extract role if captured
                        role_found = match.group(1) if match.lastindex else None
                        
                        # Check for high-impact context
                        severity = config["severity"]
                        if self._is_high_impact_context(code_context):
                            if severity == "MEDIUM":
                                severity = "HIGH"
                            elif severity == "HIGH":
                                severity = "CRITICAL"
                        
                        issues.append(AuthBypassIssue(
                            issue_type=issue_type,
                            line=line_num,
                            code=code_context,
                            severity=severity,
                            role_found=role_found
                        ))
                except re.error as e:
                    logger.warning(f"Regex error in pattern: {e}")
        
        return issues
    
    def _is_high_impact_context(self, code: str) -> bool:
        """Check if the code is in a high-impact context."""
        code_lower = code.lower()
        return any(ctx in code_lower for ctx in self.HIGH_IMPACT_CONTEXTS)
    
    def _create_finding(self, issue: AuthBypassIssue, file_path: str) -> Finding:
        """Create a Finding from an auth bypass issue."""
        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW
        }
        
        titles = {
            "role_check": "Client-Side Authorization Bypass: Role Check in JavaScript",
            "permission_check": "Client-Side Authorization: Permission Check in Frontend",
            "admin_route_guard": "Client-Side Admin Route Guard (Bypassable)",
            "hidden_element": "UI Element Hidden by Client-Side Role Check",
            "feature_flag": "Feature Flag Exposed in Client-Side Code",
            "premium_check": "Premium/Subscription Check in Client-Side Code",
        }
        
        bounty_tips = {
            "role_check": "1. Find the admin role check\n2. Open browser DevTools\n3. Modify user object: localStorage.setItem('user', JSON.stringify({...JSON.parse(localStorage.user), role: 'admin'}))\n4. Refresh and access admin features\n5. Verify no server-side check exists",
            "permission_check": "1. Intercept API calls made after permission check\n2. Replay requests without the frontend permission gate\n3. If API returns data, the check is client-only",
            "admin_route_guard": "1. Navigate directly to /admin/* routes\n2. Or modify route guard to always return true\n3. Check if API endpoints accept requests",
            "hidden_element": "1. Use DevTools to unhide the element\n2. Interact with the hidden functionality\n3. Check if actions work server-side",
            "feature_flag": "1. List all feature flags in JS\n2. Enable flags in localStorage/cookies\n3. Access unreleased features\n4. Report if features are security-sensitive",
            "premium_check": "1. Modify subscription status client-side\n2. Access premium features\n3. Verify if premium APIs accept requests\n4. HIGH IMPACT: Can bypass paywalls",
        }
        
        config = self.ROLE_PATTERNS.get(issue.issue_type, {})
        role_info = f"\n\n**Role/Permission Found:** `{issue.role_found}`" if issue.role_found else ""
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
            title=titles.get(issue.issue_type, "Client-Side Authorization Bypass"),
            description=f"{config.get('description', 'Authorization check in client-side code')}{role_info}\n\n**Code:**\n```javascript\n{issue.code}\n```",
            severity=severity_map.get(issue.severity, Severity.HIGH),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=issue.line,
                line_end=issue.line + 5,
                code_snippet=issue.code
            ),
            metadata={
                "vuln_subtype": "client_side_auth_bypass",
                "issue_type": issue.issue_type,
                "role_found": issue.role_found,
                "bounty_tip": bounty_tips.get(issue.issue_type, ""),
                "estimated_bounty": "$1,000 - $10,000+ depending on impact"
            }
        )
        
        # Add gate results
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: Pattern Detection",
            passed=True,
            score=0.90,
            details=f"Client-side auth pattern detected: {issue.issue_type}",
            evidence={"pattern_type": issue.issue_type}
        ))
        
        # Check for high-impact context
        is_high_impact = self._is_high_impact_context(issue.code)
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Impact Analysis",
            passed=True,
            score=0.95 if is_high_impact else 0.70,
            details="High-impact context detected" if is_high_impact else "Standard context",
            evidence={"high_impact": is_high_impact}
        ))
        
        return finding
