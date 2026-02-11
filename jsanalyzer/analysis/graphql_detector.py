"""
GraphQL Security Detector.
Detects GraphQL-specific vulnerabilities for bug bounty hunting.

Detects:
- Introspection enabled (information disclosure)
- Query/mutation injection points
- Batching attacks (rate limit bypass)
- Deeply nested queries (DoS)
- Authorization bypasses in resolvers
- Field suggestion exploitation
- Alias-based DoS

GraphQL bugs are highly sought after in modern web apps.
Common payouts: $500 - $10,000+
"""

import logging
import re
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# GraphQL operation patterns
GRAPHQL_PATTERNS = {
    'query': r'\bquery\s+\w*\s*[({]',
    'mutation': r'\bmutation\s+\w*\s*[({]',
    'subscription': r'\bsubscription\s+\w*\s*[({]',
    'fragment': r'\bfragment\s+\w+\s+on\s+\w+',
}

# Introspection query indicators
INTROSPECTION_PATTERNS = [
    '__schema', '__type', '__typename', '__TypeKind',
    '__Field', '__InputValue', '__EnumValue', '__Directive',
    'introspectionQuery', 'getIntrospectionQuery',
]

# Sensitive GraphQL operations
SENSITIVE_OPERATIONS = {
    'createUser': ('user_creation', Severity.HIGH),
    'updateUser': ('user_update', Severity.HIGH),
    'deleteUser': ('user_deletion', Severity.CRITICAL),
    'login': ('authentication', Severity.HIGH),
    'register': ('registration', Severity.HIGH),
    'resetPassword': ('password_reset', Severity.CRITICAL),
    'changePassword': ('password_change', Severity.CRITICAL),
    'addPaymentMethod': ('payment', Severity.CRITICAL),
    'createOrder': ('order', Severity.HIGH),
    'updateRole': ('privilege_escalation', Severity.CRITICAL),
    'setAdmin': ('privilege_escalation', Severity.CRITICAL),
    'deleteAccount': ('account_deletion', Severity.CRITICAL),
    'exportData': ('data_export', Severity.HIGH),
    'createApiKey': ('api_key', Severity.HIGH),
}

# GraphQL client libraries
GRAPHQL_CLIENTS = [
    'graphql', 'apollo', 'urql', 'relay', 'graphql-request',
    'ApolloClient', 'useMutation', 'useQuery', 'gql', 'graphql-tag'
]


@dataclass
class GraphQLEndpoint:
    """Detected GraphQL endpoint information."""
    url: str
    line: int
    operations: List[str] = field(default_factory=list)
    has_introspection: bool = False
    variables: List[str] = field(default_factory=list)
    context_code: str = ""


@dataclass 
class GraphQLVulnerability:
    """Represents a GraphQL vulnerability."""
    vuln_type: str
    description: str
    line: int
    severity: Severity
    endpoint: Optional[str] = None
    operation: Optional[str] = None
    evidence: str = ""
    exploitation_steps: List[str] = field(default_factory=list)


class GraphQLDetector:
    """
    GraphQL Security Vulnerability Detector.
    
    Key Detection Areas:
    
    1. INTROSPECTION ENABLED
       - Allows attackers to map entire API schema
       - Discovers hidden mutations and queries
       - Bug bounty gold for reconnaissance
    
    2. BATCHING ATTACKS
       - Multiple queries in single request
       - Bypass rate limiting
       - Brute force login via aliases
    
    3. INJECTION VULNERABILITIES
       - User input in query variables
       - Template literal query construction
       - NoSQL injection via variables
    
    4. AUTHORIZATION BYPASS
       - Missing auth on sensitive mutations
       - Role-based access control gaps
       - Object-level authorization missing
    
    5. DENIAL OF SERVICE
       - Deeply nested queries
       - Circular fragments
       - Resource exhaustion
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """
        Detect GraphQL vulnerabilities.
        
        Args:
            parsed_file: ParsedFile object or raw source code
        
        Returns:
            List of GraphQL vulnerability findings
        """
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'url', None) or getattr(parsed_file, 'file_path', 'unknown')
            ast = parsed_file.ast
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            ast = self.parser.parse(self.source_code)
        
        findings: List[Finding] = []
        
        # Check if this file uses GraphQL
        if not self._uses_graphql():
            return findings
        
        logger.debug(f"GraphQL usage detected in {file_path}")
        
        # Detect various vulnerability classes
        findings.extend(self._detect_introspection(file_path))
        findings.extend(self._detect_batching_opportunities(file_path))
        findings.extend(self._detect_injection_points(file_path, ast))
        findings.extend(self._detect_sensitive_operations(file_path))
        findings.extend(self._detect_dos_patterns(file_path))
        findings.extend(self._detect_auth_issues(file_path, ast))
        
        logger.debug(f"Found {len(findings)} GraphQL vulnerabilities")
        return findings
    
    def _uses_graphql(self) -> bool:
        """Check if file uses GraphQL."""
        code_lower = self.source_code.lower()
        
        # Check for GraphQL clients
        if any(client.lower() in code_lower for client in GRAPHQL_CLIENTS):
            return True
        
        # Check for GraphQL operations
        for pattern in GRAPHQL_PATTERNS.values():
            if re.search(pattern, self.source_code, re.IGNORECASE):
                return True
        
        # Check for GraphQL endpoint
        if '/graphql' in code_lower or 'graphql' in code_lower:
            return True
        
        return False
    
    def _detect_introspection(self, file_path: str) -> List[Finding]:
        """Detect introspection query usage/exposure."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        for i, line in enumerate(lines, 1):
            line_lower = line.lower()
            
            for pattern in INTROSPECTION_PATTERNS:
                if pattern.lower() in line_lower:
                    # Check context to see if it's being used or just defined
                    context_start = max(0, i - 3)
                    context_end = min(len(lines), i + 3)
                    context = '\n'.join(lines[context_start:context_end])
                    
                    # Check if it's a production introspection (not dev tools)
                    if 'devTools' in context or 'development' in context:
                        continue
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                        title=f"GraphQL Introspection Detected",
                        description=(
                            f"GraphQL introspection query pattern `{pattern}` detected. "
                            "If introspection is enabled in production, attackers can:\n\n"
                            "1. Discover all types, queries, and mutations\n"
                            "2. Find hidden/internal API endpoints\n"
                            "3. Map authorization requirements\n"
                            "4. Identify sensitive data fields\n\n"
                            "**Exploitation:**\n"
                            "```graphql\n"
                            "query { __schema { types { name fields { name } } } }\n"
                            "```\n\n"
                            "**Bounty Tip:** Test if introspection is disabled in production. "
                            "Use tools like `graphql-voyager` to visualize the schema."
                        ),
                        severity=Severity.MEDIUM,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i,
                            code_snippet=line.strip()[:200]
                        ),
                        metadata={
                            "pattern": pattern,
                            "graphql_issue": "introspection",
                            "bounty_potential": "MEDIUM - Info disclosure enabling further attacks"
                        }
                    ))
                    break  # One finding per line
        
        return findings
    
    def _detect_batching_opportunities(self, file_path: str) -> List[Finding]:
        """Detect GraphQL batching/aliasing opportunities."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        # Look for mutations that could be batched
        batching_patterns = [
            (r'mutation\s+\w*login', 'login', 'Brute force via batched login attempts'),
            (r'mutation\s+\w*verify', 'verification', 'OTP bypass via batched verification'),
            (r'mutation\s+\w*reset', 'password_reset', 'Account takeover via batched reset'),
            (r'mutation\s+\w*check', 'validation', 'Bypass checks via batched requests'),
            (r'mutation\s+\w*validate', 'validation', 'Bypass validation via batched requests'),
        ]
        
        for i, line in enumerate(lines, 1):
            line_lower = line.lower()
            
            for pattern, vuln_type, desc in batching_patterns:
                if re.search(pattern, line_lower):
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.GRAPHQL_ISSUE,
                        title=f"GraphQL Batching Attack Vector: {vuln_type}",
                        description=(
                            f"{desc}\n\n"
                            "GraphQL allows multiple operations in a single request using aliases:\n\n"
                            "```graphql\n"
                            "mutation {\n"
                            "  a1: login(user: \"admin\", pass: \"pass1\") { token }\n"
                            "  a2: login(user: \"admin\", pass: \"pass2\") { token }\n"
                            "  a3: login(user: \"admin\", pass: \"pass3\") { token }\n"
                            "  # ... 1000 more attempts\n"
                            "}\n"
                            "```\n\n"
                            "**Impact:** Bypass rate limiting, brute force attacks, resource exhaustion.\n\n"
                            "**Bounty Tip:** Test if server limits query complexity or batched operations."
                        ),
                        severity=Severity.HIGH,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i,
                            code_snippet=line.strip()[:200]
                        ),
                        metadata={
                            "graphql_issue": "batching",
                            "attack_type": vuln_type,
                            "bounty_potential": "HIGH - Rate limit bypass often leads to account takeover"
                        }
                    ))
        
        return findings
    
    def _detect_injection_points(self, file_path: str, ast: Any) -> List[Finding]:
        """Detect GraphQL injection vulnerabilities."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        # Pattern 1: String interpolation in GraphQL queries
        # This is dangerous as it can lead to injection
        injection_patterns = [
            (r'`[^`]*\$\{[^}]*\}[^`]*query\s', 'Query injection via template literal'),
            (r'`[^`]*query[^`]*\$\{[^}]*\}[^`]*`', 'Variable injection in query'),
            (r"['\"].*\+.*['\"].*query", 'Query construction via concatenation'),
            (r'gql\s*`[^`]*\$\{', 'Dynamic query construction'),
        ]
        
        for i, line in enumerate(lines, 1):
            for pattern, desc in injection_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.GRAPHQL_ISSUE,
                        title=f"GraphQL Injection: {desc}",
                        description=(
                            f"Detected {desc}. User input appears to be directly "
                            "interpolated into GraphQL query string.\n\n"
                            "**Vulnerable Pattern:**\n"
                            "```javascript\n"
                            "// DANGEROUS - allows injection\n"
                            "const query = `query { user(id: \"${userId}\") { ... } }`;\n"
                            "```\n\n"
                            "**Safe Pattern:**\n"
                            "```javascript\n"
                            "// SAFE - uses variables\n"
                            "const query = `query GetUser($id: ID!) { user(id: $id) { ... } }`;\n"
                            "client.query({ query, variables: { id: userId } });\n"
                            "```\n\n"
                            "**Exploitation:** Inject GraphQL fragments or modify query structure."
                        ),
                        severity=Severity.HIGH,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i,
                            code_snippet=line.strip()[:200]
                        ),
                        metadata={
                            "graphql_issue": "injection",
                            "bounty_potential": "HIGH - Query manipulation can lead to data exfiltration"
                        }
                    ))
        
        return findings
    
    def _detect_sensitive_operations(self, file_path: str) -> List[Finding]:
        """Detect sensitive GraphQL operations that need extra scrutiny."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for operation, (category, severity) in SENSITIVE_OPERATIONS.items():
                # Check for mutation/query with sensitive name
                pattern = rf'\b(mutation|query)\s+\w*{operation}'
                if re.search(pattern, line, re.IGNORECASE):
                    # Check for auth in surrounding context
                    context_start = max(0, i - 10)
                    context_end = min(len(lines), i + 10)
                    context = '\n'.join(lines[context_start:context_end])
                    
                    has_auth = any(auth in context.lower() for auth in 
                                   ['authorization', 'token', 'authenticated', 'auth', 'jwt'])
                    
                    if not has_auth:
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                            title=f"Sensitive GraphQL Operation: {operation}",
                            description=(
                                f"Detected sensitive `{category}` operation without visible "
                                "authorization check in client code.\n\n"
                                "**Questions to verify:**\n"
                                "1. Is this mutation protected server-side?\n"
                                "2. Can it be called by unauthenticated users?\n"
                                "3. Is there proper ownership validation?\n\n"
                                "**Bounty Tip:** Test if operation can be called without auth "
                                "or with another user's context."
                            ),
                            severity=severity,
                            source_url=file_path,
                            location=Location(
                                file_path=file_path,
                                line_start=i,
                                line_end=i,
                                code_snippet=line.strip()[:200]
                            ),
                            metadata={
                                "graphql_issue": "sensitive_operation",
                                "operation": operation,
                                "category": category,
                                "bounty_potential": f"{severity.value.upper()} - {category} operations are high-value targets"
                            }
                        ))
        
        return findings
    
    def _detect_dos_patterns(self, file_path: str) -> List[Finding]:
        """Detect potential GraphQL DoS vulnerabilities."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        content = self.source_code
        
        # Pattern 1: Deeply nested queries
        # Count nesting level in GraphQL queries
        query_blocks = re.findall(r'(?:query|mutation)\s*[^{]*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}', 
                                  content, re.DOTALL | re.IGNORECASE)
        
        for block in query_blocks:
            nesting = block.count('{')
            if nesting > 5:
                # Find the line
                line_num = 1
                for i, line in enumerate(lines, 1):
                    if block[:50] in line:
                        line_num = i
                        break
                
                findings.append(Finding(
                    vulnerability_type=VulnerabilityType.GRAPHQL_ISSUE,
                    title=f"GraphQL Deep Nesting Detected (depth: {nesting})",
                    description=(
                        f"GraphQL query with {nesting} levels of nesting detected. "
                        "Deep nesting can lead to:\n\n"
                        "1. **DoS via resource exhaustion**\n"
                        "2. **N+1 query explosion**\n"
                        "3. **Memory exhaustion**\n\n"
                        "**Example Attack:**\n"
                        "```graphql\n"
                        "query DoS {\n"
                        "  users { friends { friends { friends { friends { ... } } } } }\n"
                        "}\n"
                        "```\n\n"
                        "**Bounty Tip:** Check if server limits query depth/complexity."
                    ),
                    severity=Severity.MEDIUM,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=line_num,
                        line_end=line_num,
                        code_snippet=block[:200]
                    ),
                    metadata={
                        "graphql_issue": "deep_nesting",
                        "nesting_depth": nesting,
                        "bounty_potential": "MEDIUM - DoS via query complexity"
                    }
                ))
        
        # Pattern 2: Fragment spreads (potential circular reference)
        if '...Fragment' in content or re.search(r'\.\.\.\w+Fragment', content):
            for i, line in enumerate(lines, 1):
                if re.search(r'\.\.\.\w+', line) and 'Fragment' in line:
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.GRAPHQL_ISSUE,
                        title="GraphQL Fragment Usage - Check for Circular References",
                        description=(
                            "Fragment spreads detected. If fragments reference each other "
                            "circularly, it can cause infinite loops.\n\n"
                            "**Check for:**\n"
                            "- FragmentA spreads FragmentB\n"
                            "- FragmentB spreads FragmentA\n\n"
                            "**Bounty Tip:** Try creating circular fragment references."
                        ),
                        severity=Severity.LOW,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i,
                            code_snippet=line.strip()[:200]
                        ),
                        metadata={
                            "graphql_issue": "fragments",
                            "bounty_potential": "LOW - Requires server misconfiguration"
                        }
                    ))
                    break  # One finding is enough
        
        return findings
    
    def _detect_auth_issues(self, file_path: str, ast: Any) -> List[Finding]:
        """Detect potential authorization issues in GraphQL usage."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        # Look for GraphQL calls without auth headers
        for i, line in enumerate(lines, 1):
            # Check for GraphQL client configuration
            if any(client in line for client in ['ApolloClient', 'createClient', 'GraphQLClient']):
                # Look for auth configuration in surrounding context
                context_start = max(0, i - 10)
                context_end = min(len(lines), i + 15)
                context = '\n'.join(lines[context_start:context_end])
                
                has_auth_header = any(auth in context.lower() for auth in 
                                      ['authorization', 'bearer', 'x-auth', 'token', 'credentials'])
                
                if not has_auth_header:
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.GRAPHQL_ISSUE,
                        title="GraphQL Client Without Visible Auth Configuration",
                        description=(
                            "GraphQL client instantiation detected without visible "
                            "authentication header configuration.\n\n"
                            "**Potential Issues:**\n"
                            "1. Sensitive queries may be made without authentication\n"
                            "2. Auth token may not be refreshed properly\n"
                            "3. CORS credentials may not be sent\n\n"
                            "**Bounty Tip:** Check if protected queries can be made without auth."
                        ),
                        severity=Severity.LOW,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i,
                            code_snippet=line.strip()[:200]
                        ),
                        metadata={
                            "graphql_issue": "auth_config",
                            "bounty_potential": "LOW-MEDIUM - Depends on server-side validation"
                        }
                    ))
        
        return findings
