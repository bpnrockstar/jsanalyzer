"""
Privilege Boundary Detector
============================

Identifies client-side authorization checks that can be bypassed.

This is a CRITICAL detector for bug bounty hunters because:
- Client-side auth checks are trivially bypassable
- Often leads to privilege escalation (user → admin)
- High-severity findings with low effort

Detection Categories:
1. Role/Permission Checks (if (user.isAdmin))
2. Feature Flag Checks (if (features.premium))
3. Financial Checks (if (balance >= price))
4. Subscription Tier Checks (if (tier === 'pro'))
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity
from jsanalyzer.analysis.ast_parser import ASTParser
from jsanalyzer.analysis.detector import Analyzer

logger = logging.getLogger(__name__)


@dataclass
class PrivilegeBoundary:
    """Represents a detected privilege boundary."""
    check_type: str  # 'role', 'feature_flag', 'financial', 'subscription'
    variable: str
    condition: str
    protected_action: str
    severity: Severity
    line: int
    code_snippet: str


class PrivilegeBoundaryDetector(Analyzer):
    """
    Detects client-side authorization checks.
    
    These are CRITICAL vulnerabilities because:
    - JavaScript runs in the browser (attacker-controlled)
    - Variables can be modified via DevTools
    - Checks can be bypassed by modifying the condition
    """
    
    # Role/Permission Variables
    ROLE_PATTERNS = [
        r'\b(is_?admin|isAdmin|admin)\b',
        r'\b(is_?moderator|isModerator|moderator)\b',
        r'\b(is_?owner|isOwner|owner)\b',
        r'\b(role|user_role|userRole)\b',
        r'\b(permission|permissions|perms)\b',
        r'\b(can_?delete|canDelete)\b',
        r'\b(can_?edit|canEdit)\b',
        r'\b(can_?access|canAccess)\b',
        r'\b(has_?access|hasAccess)\b',
    ]
    
    # Feature Flag Variables
    FEATURE_FLAG_PATTERNS = [
        r'\b(features?\.[a-zA-Z_]+)\b',
        r'\b(flags?\.[a-zA-Z_]+)\b',
        r'\b(enabled|disabled)\b',
        r'\b(is_?enabled|isEnabled)\b',
        r'\b(premium|pro|enterprise)\b',
    ]
    
    # Financial Variables
    FINANCIAL_PATTERNS = [
        r'\b(balance|account_balance|accountBalance)\b',
        r'\b(credits?|tokens?)\b',
        r'\b(price|cost|amount)\b',
        r'\b(wallet|funds)\b',
        r'\b(payment_status|paymentStatus)\b',
    ]
    
    # Subscription Variables
    SUBSCRIPTION_PATTERNS = [
        r'\b(subscription|plan|tier)\b',
        r'\b(is_?premium|isPremium)\b',
        r'\b(is_?pro|isPro)\b',
        r'\b(member_?level|memberLevel)\b',
    ]
    
    def analyze(self, parsed_file) -> List[Finding]:
        """Detect client-side privilege boundaries."""
        findings = []
        
        if not parsed_file or not parsed_file.ast:
            return findings
        
        # Walk AST looking for conditional statements
        for node in self.parser.walk(parsed_file.ast):
            if node.type in ('IfStatement', 'if_statement', 'ConditionalExpression', 'conditional_expression'):
                boundary = self._analyze_conditional(node, parsed_file)
                if boundary:
                    finding = self._create_finding(boundary, parsed_file)
                    findings.append(finding)
        
        return findings
    
    def _analyze_conditional(self, node: Any, parsed_file: Any) -> Optional[PrivilegeBoundary]:
        """Analyze a conditional statement for privilege checks."""
        # Get condition code
        condition_code = self.parser.get_node_text(node)
        if not condition_code:
            return None
        
        # Check for role-based checks
        for pattern in self.ROLE_PATTERNS:
            if re.search(pattern, condition_code, re.IGNORECASE):
                return self._create_boundary(
                    check_type='role',
                    variable=self._extract_variable(condition_code, pattern),
                    condition=condition_code,
                    node=node,
                    severity=Severity.HIGH
                )
        
        # Check for feature flags
        for pattern in self.FEATURE_FLAG_PATTERNS:
            if re.search(pattern, condition_code, re.IGNORECASE):
                return self._create_boundary(
                    check_type='feature_flag',
                    variable=self._extract_variable(condition_code, pattern),
                    condition=condition_code,
                    node=node,
                    severity=Severity.MEDIUM
                )
        
        # Check for financial checks
        for pattern in self.FINANCIAL_PATTERNS:
            if re.search(pattern, condition_code, re.IGNORECASE):
                # Financial checks are CRITICAL
                return self._create_boundary(
                    check_type='financial',
                    variable=self._extract_variable(condition_code, pattern),
                    condition=condition_code,
                    node=node,
                    severity=Severity.CRITICAL
                )
        
        # Check for subscription checks
        for pattern in self.SUBSCRIPTION_PATTERNS:
            if re.search(pattern, condition_code, re.IGNORECASE):
                return self._create_boundary(
                    check_type='subscription',
                    variable=self._extract_variable(condition_code, pattern),
                    condition=condition_code,
                    node=node,
                    severity=Severity.HIGH
                )
        
        return None
    
    def _create_boundary(
        self,
        check_type: str,
        variable: str,
        condition: str,
        node: Any,
        severity: Severity
    ) -> PrivilegeBoundary:
        """Create a PrivilegeBoundary object."""
        # Extract protected action (what happens if check passes)
        protected_action = self._extract_protected_action(node)
        
        return PrivilegeBoundary(
            check_type=check_type,
            variable=variable,
            condition=condition,
            protected_action=protected_action,
            severity=severity,
            line=node.line if hasattr(node, 'line') else 0,
            code_snippet=self.parser.get_node_text(node)[:200]
        )
    
    def _extract_variable(self, code: str, pattern: str) -> str:
        """Extract the variable name from code."""
        match = re.search(pattern, code, re.IGNORECASE)
        if match:
            return match.group(1) if match.lastindex else match.group(0)
        return "unknown"
    
    def _extract_protected_action(self, node: Any) -> str:
        """Extract what action is protected by this check."""
        # Look for function calls in the consequent
        if hasattr(node, 'consequent'):
            consequent_text = self.parser.get_node_text(node.consequent)
            if consequent_text:
                # Extract function names
                functions = re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*\(', consequent_text)
                if functions:
                    return f"Calls: {', '.join(functions[:3])}"
        
        return "Protected code block"
    
    def _create_finding(self, boundary: PrivilegeBoundary, parsed_file: Any) -> Finding:
        """Convert PrivilegeBoundary to Finding."""
        
        # Customize message based on check type
        if boundary.check_type == 'role':
            title = f"Client-Side Role Check: {boundary.variable}"
            description = f"""
**CRITICAL: Client-Side Authorization Bypass**

A role/permission check is performed entirely in client-side JavaScript:
```javascript
{boundary.condition}
```

**Why This is Exploitable:**
1. JavaScript runs in the browser (attacker-controlled environment)
2. The variable `{boundary.variable}` can be modified via DevTools
3. The condition can be bypassed by editing the code or changing the variable

**Attack Vector:**
1. Open DevTools Console
2. Set `{boundary.variable} = true` (or appropriate value)
3. Access protected functionality: {boundary.protected_action}

**Impact:** Privilege Escalation (User → Admin)
"""
        
        elif boundary.check_type == 'financial':
            title = f"Client-Side Financial Check: {boundary.variable}"
            description = f"""
**CRITICAL: Client-Side Payment Bypass**

A financial/payment check is performed in client-side JavaScript:
```javascript
{boundary.condition}
```

**Why This is Exploitable:**
1. The variable `{boundary.variable}` is controlled by the client
2. An attacker can modify the value to bypass payment checks
3. This can lead to unauthorized purchases, free premium features, etc.

**Attack Vector:**
1. Intercept and modify the `{boundary.variable}` variable
2. Bypass payment validation
3. Access paid features for free

**Impact:** Financial Loss, Unauthorized Access to Premium Features
"""
        
        elif boundary.check_type == 'feature_flag':
            title = f"Client-Side Feature Flag: {boundary.variable}"
            description = f"""
**HIGH: Client-Side Feature Gate Bypass**

A feature flag check is performed in client-side JavaScript:
```javascript
{boundary.condition}
```

**Why This is Exploitable:**
1. Feature flags should be enforced server-side
2. Client-side checks can be bypassed by modifying `{boundary.variable}`
3. May expose beta/unreleased features

**Attack Vector:**
1. Modify `{boundary.variable}` to enable the feature
2. Access hidden/premium functionality

**Impact:** Unauthorized Feature Access
"""
        
        else:  # subscription
            title = f"Client-Side Subscription Check: {boundary.variable}"
            description = f"""
**HIGH: Client-Side Subscription Bypass**

A subscription tier check is performed in client-side JavaScript:
```javascript
{boundary.condition}
```

**Why This is Exploitable:**
1. Subscription checks must be server-side
2. The variable `{boundary.variable}` can be modified
3. Free users can access premium features

**Attack Vector:**
1. Modify `{boundary.variable}` to 'premium' or 'pro'
2. Bypass subscription restrictions

**Impact:** Unauthorized Access to Premium Features
"""
        
        return Finding(
            title=title,
            description=description.strip(),
            severity=boundary.severity,
            confidence=95,  # High confidence - these are clear patterns
            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
            file_path=parsed_file.file_path,
            line_start=boundary.line,
            line_end=boundary.line,
            code_snippet=boundary.code_snippet,
            source_url=parsed_file.source_url,
            metadata={
                "check_type": boundary.check_type,
                "variable": boundary.variable,
                "condition": boundary.condition,
                "protected_action": boundary.protected_action,
                "bypass_method": "DevTools Console Variable Modification",
                "remediation": "Move authorization check to server-side API endpoint"
            },
            remediation=f"""
**Immediate Fix:**
1. Remove the client-side check for `{boundary.variable}`
2. Implement server-side authorization in the API endpoint
3. Validate user permissions on EVERY request

**Example (Server-Side):**
```javascript
// Server-side (Node.js/Express)
app.post('/api/admin/action', authenticateUser, (req, res) => {{
  if (req.user.role !== 'admin') {{
    return res.status(403).json({{ error: 'Forbidden' }});
  }}
  // Perform admin action
}});
```

**Never Trust Client-Side Checks for Security**
"""
        )


def detect_privilege_boundaries(parsed_file) -> List[Finding]:
    """Convenience function to detect privilege boundaries."""
    detector = PrivilegeBoundaryDetector()
    return detector.analyze(parsed_file)
