"""
GraphQL Deep Scanner - Advanced GraphQL Security Analysis.

Detects:
- Introspection queries enabled in production
- Circular/recursive queries (DoS)
- Sensitive field exposure (password, token, secret)
- Missing authorization on mutations
- Batching attack vectors
- Field suggestion attacks
"""

import re
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, Severity, VulnerabilityType, Location
from jsanalyzer.core.parsed_file import ParsedFile

logger = logging.getLogger(__name__)


@dataclass
class GraphQLEndpoint:
    """Represents a discovered GraphQL endpoint."""
    url: str
    line: int
    context: str
    has_introspection: bool = False
    sensitive_fields: List[str] = None
    
    def __post_init__(self):
        if self.sensitive_fields is None:
            self.sensitive_fields = []


class GraphQLDeepScanner:
    """
    Advanced GraphQL vulnerability scanner.
    
    Focuses on client-side GraphQL usage patterns that indicate
    security issues in the GraphQL API.
    """
    
    def __init__(self):
        # GraphQL endpoint patterns
        self.endpoint_patterns = [
            r'["\']https?://[^"\']+/graphql["\']',
            r'["\']https?://[^"\']+/api/graphql["\']',
            r'["\']https?://[^"\']+/v\d+/graphql["\']',
            r'endpoint\s*[:=]\s*["\'][^"\']*graphql["\']',
            r'uri\s*[:=]\s*["\'][^"\']*graphql["\']',
        ]
        
        # Introspection query signatures
        self.introspection_patterns = [
            r'__schema',
            r'__type',
            r'IntrospectionQuery',
            r'getIntrospectionQuery',
            r'introspectionQuery',
        ]
        
        # Sensitive field names
        self.sensitive_fields = [
            'password', 'secret', 'token', 'apiKey', 'api_key',
            'privateKey', 'private_key', 'accessToken', 'access_token',
            'refreshToken', 'refresh_token', 'sessionId', 'session_id',
            'ssn', 'creditCard', 'credit_card', 'cvv', 'pin',
            'internalId', 'internal_id', 'adminToken', 'admin_token'
        ]
        
        # Circular query patterns (recursive fragments)
        self.circular_patterns = [
            r'fragment\s+(\w+)\s+on\s+\w+\s*{[^}]*\.\.\.\1',  # Self-referencing fragment
            r'query.*{.*{.*{.*{.*{',  # Deep nesting (5+ levels)
        ]
        
        # Mutation patterns without auth checks
        self.mutation_patterns = [
            r'mutation\s+\w*\s*\([^)]*\)\s*{[^}]*delete',
            r'mutation\s+\w*\s*\([^)]*\)\s*{[^}]*update',
            r'mutation\s+\w*\s*\([^)]*\)\s*{[^}]*create',
            r'mutation\s+\w*\s*\([^)]*\)\s*{[^}]*admin',
        ]
        
        # Batching attack patterns
        self.batch_patterns = [
            r'queries\s*:\s*\[',  # Array of queries
            r'operationName.*operationName.*operationName',  # Multiple operations
        ]
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """
        Main detection method.
        
        Args:
            parsed_file: ParsedFile or code string
            
        Returns:
            List of GraphQL security findings
        """
        findings: List[Finding] = []
        
        # Extract code and metadata
        if isinstance(parsed_file, ParsedFile):
            code = parsed_file.content
            file_path = parsed_file.file_path or parsed_file.url or "unknown"
        else:
            code = str(parsed_file)
            file_path = "unknown"
        
        # Skip if no GraphQL usage detected
        if not self._has_graphql(code):
            return findings
        
        # 1. Detect GraphQL endpoints
        endpoints = self._find_endpoints(code, file_path)
        
        # 2. Check for introspection exposure
        findings.extend(self._check_introspection(code, file_path, endpoints))
        
        # 3. Check for sensitive field exposure
        findings.extend(self._check_sensitive_fields(code, file_path))
        
        # 4. Check for circular/recursive queries (DoS)
        findings.extend(self._check_circular_queries(code, file_path))
        
        # 5. Check for unprotected mutations
        findings.extend(self._check_mutations(code, file_path))
        
        # 6. Check for batching attacks
        findings.extend(self._check_batching(code, file_path))
        
        # 7. Check for field suggestion attacks
        findings.extend(self._check_field_suggestions(code, file_path))
        
        return findings
    
    def _has_graphql(self, code: str) -> bool:
        """Quick check if code uses GraphQL."""
        graphql_indicators = [
            'graphql', 'apollo', 'query {', 'mutation {',
            'subscription {', 'fragment ', '__typename'
        ]
        code_lower = code.lower()
        return any(indicator in code_lower for indicator in graphql_indicators)
    
    def _find_endpoints(self, code: str, file_path: str) -> List[GraphQLEndpoint]:
        """Find GraphQL endpoint URLs in code."""
        endpoints = []
        lines = code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.endpoint_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    url = match.group(0).strip('"\'')
                    endpoints.append(GraphQLEndpoint(
                        url=url,
                        line=i,
                        context=line.strip()
                    ))
        
        return endpoints
    
    def _check_introspection(
        self, 
        code: str, 
        file_path: str,
        endpoints: List[GraphQLEndpoint]
    ) -> List[Finding]:
        """Check if introspection queries are used (production risk)."""
        findings = []
        lines = code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.introspection_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.OTHER,
                        severity=Severity.MEDIUM,
                        title="GraphQL Introspection Query Detected",
                        description=f"""
**GraphQL Introspection Exposure**

The application uses GraphQL introspection queries, which can leak the entire API schema.

**Risk:**
- Attackers can discover all queries, mutations, and types
- Hidden/internal fields become visible
- Enables automated attack surface mapping

**Location:** `{file_path}:{i}`

**Code:**
```javascript
{line.strip()}
```

**Recommendation:**
1. Disable introspection in production environments
2. Use schema whitelisting for allowed queries
3. Implement query complexity analysis
                        """.strip(),
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i
                        ),
                        remediation="Disable introspection: `introspection: process.env.NODE_ENV !== 'production'`",
                        ast_score=0.8,
                        context_score=0.7,
                        exploit_score=0.6
                    )
                    finding.metadata['graphql_issue'] = 'introspection'
                    finding.metadata['pattern'] = pattern
                    findings.append(finding)
        
        return findings
    
    def _check_sensitive_fields(self, code: str, file_path: str) -> List[Finding]:
        """Check for queries requesting sensitive fields."""
        findings = []
        lines = code.split('\n')
        
        # Look for GraphQL queries with sensitive field names
        in_query = False
        query_start = 0
        
        for i, line in enumerate(lines, 1):
            # Detect query/mutation blocks
            if re.search(r'(query|mutation|subscription)\s+\w*\s*[({]', line, re.IGNORECASE):
                in_query = True
                query_start = i
            
            if in_query:
                for field in self.sensitive_fields:
                    # Match field name in GraphQL query syntax
                    if re.search(rf'\b{field}\b', line, re.IGNORECASE):
                        finding = Finding(
                            vulnerability_type=VulnerabilityType.OTHER,
                            severity=Severity.HIGH,
                            title=f"GraphQL Sensitive Field Exposure: {field}",
                            description=f"""
**Sensitive Data in GraphQL Query**

The application queries a sensitive field `{field}` via GraphQL.

**Risk:**
- Sensitive data may be exposed in client-side code
- Data could be logged or cached insecurely
- Potential for unauthorized access if authorization is missing

**Location:** `{file_path}:{i}`

**Code:**
```javascript
{line.strip()}
```

**Recommendation:**
1. Verify server-side authorization for this field
2. Use field-level permissions (e.g., `@auth` directive)
3. Avoid fetching sensitive data unless absolutely necessary
4. Implement data masking for sensitive fields
                            """.strip(),
                            location=Location(
                                file_path=file_path,
                                line_start=i,
                                line_end=i
                            ),
                            remediation=f"Add field-level authorization: `{field}: String @auth(requires: ADMIN)`",
                            ast_score=0.85,
                            context_score=0.8,
                            exploit_score=0.75
                        )
                        finding.metadata['graphql_issue'] = 'sensitive_field'
                        finding.metadata['field_name'] = field
                        findings.append(finding)
                
                # Exit query block on closing brace
                if '}' in line and line.count('}') >= line.count('{'):
                    in_query = False
        
        return findings
    
    def _check_circular_queries(self, code: str, file_path: str) -> List[Finding]:
        """Check for circular/recursive queries (DoS risk)."""
        findings = []
        lines = code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.circular_patterns:
                match = re.search(pattern, line, re.DOTALL)
                if match:
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.OTHER,
                        severity=Severity.HIGH,
                        title="GraphQL Circular Query (DoS Risk)",
                        description=f"""
**GraphQL Circular/Recursive Query Detected**

The application uses a circular or deeply nested GraphQL query that can cause DoS.

**Risk:**
- Server resource exhaustion
- Database query explosion
- API rate limit bypass via single complex query

**Location:** `{file_path}:{i}`

**Code:**
```javascript
{line.strip()[:200]}...
```

**Attack Scenario:**
An attacker can craft a query like:
```graphql
query {{
  user {{
    friends {{
      friends {{
        friends {{
          # ... 100 levels deep
        }}
      }}
    }}
  }}
}}
```

**Recommendation:**
1. Implement query depth limiting (max 5-7 levels)
2. Add query complexity analysis
3. Use query cost calculation and limits
                        """.strip(),
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i
                        ),
                        remediation="Add depth limiting: `validationRules: [depthLimit(5)]`",
                        ast_score=0.9,
                        context_score=0.8,
                        exploit_score=0.85
                    )
                    finding.metadata['graphql_issue'] = 'circular_query'
                    findings.append(finding)
        
        return findings
    
    def _check_mutations(self, code: str, file_path: str) -> List[Finding]:
        """Check for mutations without authorization checks."""
        findings = []
        lines = code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.mutation_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Check if there's an auth check nearby
                    context_start = max(0, i - 5)
                    context_end = min(len(lines), i + 5)
                    context = '\n'.join(lines[context_start:context_end])
                    
                    has_auth = bool(re.search(
                        r'(auth|token|permission|role|@auth|requireAuth)',
                        context,
                        re.IGNORECASE
                    ))
                    
                    if not has_auth:
                        finding = Finding(
                            vulnerability_type=VulnerabilityType.OTHER,
                            severity=Severity.CRITICAL,
                            title="GraphQL Mutation Without Authorization",
                            description=f"""
**Unprotected GraphQL Mutation**

A destructive GraphQL mutation lacks visible authorization checks.

**Risk:**
- Unauthorized data modification
- Privilege escalation
- Data deletion by unauthenticated users

**Location:** `{file_path}:{i}`

**Code:**
```javascript
{line.strip()}
```

**Recommendation:**
1. Add `@auth` directive to mutation
2. Implement resolver-level authorization
3. Validate user permissions before mutation
                            """.strip(),
                            location=Location(
                                file_path=file_path,
                                line_start=i,
                                line_end=i
                            ),
                            remediation="Add authorization: `deleteThing(id: ID!): Thing @auth(requires: ADMIN)`",
                            ast_score=0.9,
                            context_score=0.7,
                            exploit_score=0.95
                        )
                        finding.metadata['graphql_issue'] = 'unprotected_mutation'
                        findings.append(finding)
        
        return findings
    
    def _check_batching(self, code: str, file_path: str) -> List[Finding]:
        """Check for batching attack vectors."""
        findings = []
        lines = code.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.batch_patterns:
                if re.search(pattern, line):
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.OTHER,
                        severity=Severity.MEDIUM,
                        title="GraphQL Batching Attack Vector",
                        description=f"""
**GraphQL Query Batching Detected**

The application uses query batching, which can be abused for rate limit bypass.

**Risk:**
- Send 1000 queries in a single HTTP request
- Bypass rate limiting (counted as 1 request)
- Amplification attacks

**Location:** `{file_path}:{i}`

**Code:**
```javascript
{line.strip()}
```

**Recommendation:**
1. Limit batch size (e.g., max 10 queries per request)
2. Apply rate limiting to total query count, not HTTP requests
3. Implement query cost analysis
                        """.strip(),
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i
                        ),
                        remediation="Limit batching: `batchMax: 10` in Apollo config",
                        ast_score=0.7,
                        context_score=0.6,
                        exploit_score=0.65
                    )
                    finding.metadata['graphql_issue'] = 'batching'
                    findings.append(finding)
        
        return findings
    
    def _check_field_suggestions(self, code: str, file_path: str) -> List[Finding]:
        """Check for field suggestion leaks."""
        findings = []
        
        # Look for error handling that might leak field suggestions
        if re.search(r'(DidYouMean|suggestions?|similar)', code, re.IGNORECASE):
            lines = code.split('\n')
            for i, line in enumerate(lines, 1):
                if re.search(r'(DidYouMean|suggestions?)', line, re.IGNORECASE):
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
                        severity=Severity.LOW,
                        title="GraphQL Field Suggestion Leak",
                        description=f"""
**GraphQL Field Suggestions Enabled**

The application may leak field names via "Did you mean?" suggestions.

**Risk:**
- Attackers can enumerate hidden fields
- Discover internal/admin-only fields
- Map the schema without introspection

**Location:** `{file_path}:{i}`

**Recommendation:**
Disable field suggestions in production: `fieldSuggestions: false`
                        """.strip(),
                        location=Location(
                            file_path=file_path,
                            line_start=i,
                            line_end=i
                        ),
                        remediation="Disable suggestions in GraphQL config",
                        ast_score=0.6,
                        context_score=0.5,
                        exploit_score=0.4
                    )
                    finding.metadata['graphql_issue'] = 'field_suggestions'
                    findings.append(finding)
        
        return findings
