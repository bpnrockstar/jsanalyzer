"""
IDOR (Insecure Direct Object Reference) Detector.
High-value bounty hunter detector for access control vulnerabilities.

Detects:
- User-controlled IDs in API calls without authorization checks
- Predictable/enumerable object identifiers
- Direct object access patterns bypassing access control
- Missing ownership validation on sensitive operations

Common payouts: $500 - $50,000+ depending on impact
"""

import logging
import re
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# API patterns that commonly have IDOR vulnerabilities
SENSITIVE_ENDPOINTS = {
    # User data access
    'user': {'severity': Severity.HIGH, 'description': 'User profile/data access'},
    'profile': {'severity': Severity.HIGH, 'description': 'User profile access'},
    'account': {'severity': Severity.HIGH, 'description': 'Account data access'},
    'member': {'severity': Severity.MEDIUM, 'description': 'Member data access'},
    
    # Financial/transactional
    'order': {'severity': Severity.CRITICAL, 'description': 'Order data access'},
    'payment': {'severity': Severity.CRITICAL, 'description': 'Payment data access'},
    'invoice': {'severity': Severity.CRITICAL, 'description': 'Invoice data access'},
    'transaction': {'severity': Severity.CRITICAL, 'description': 'Transaction data access'},
    'subscription': {'severity': Severity.HIGH, 'description': 'Subscription data access'},
    
    # Documents/files
    'document': {'severity': Severity.HIGH, 'description': 'Document access'},
    'file': {'severity': Severity.HIGH, 'description': 'File access'},
    'attachment': {'severity': Severity.MEDIUM, 'description': 'Attachment access'},
    'upload': {'severity': Severity.MEDIUM, 'description': 'Upload access'},
    'download': {'severity': Severity.HIGH, 'description': 'Download access'},
    
    # Messages/communication
    'message': {'severity': Severity.HIGH, 'description': 'Message access'},
    'chat': {'severity': Severity.HIGH, 'description': 'Chat access'},
    'conversation': {'severity': Severity.HIGH, 'description': 'Conversation access'},
    'notification': {'severity': Severity.MEDIUM, 'description': 'Notification access'},
    
    # Admin/privileged
    'admin': {'severity': Severity.CRITICAL, 'description': 'Admin functionality access'},
    'settings': {'severity': Severity.MEDIUM, 'description': 'Settings access'},
    'config': {'severity': Severity.HIGH, 'description': 'Configuration access'},
    
    # Data/records
    'record': {'severity': Severity.MEDIUM, 'description': 'Record access'},
    'report': {'severity': Severity.HIGH, 'description': 'Report access'},
    'export': {'severity': Severity.HIGH, 'description': 'Data export access'},
}

# URL parameter patterns that often contain object IDs
ID_PARAM_PATTERNS = [
    r'[?&](id|user_?id|account_?id|order_?id|doc_?id)=',
    r'[?&]([a-z]+_id)=',
    r'[?&](uuid|guid)=',
]

# HTTP methods that can be exploited for IDOR
DANGEROUS_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']

# User-controlled sources for IDs
USER_CONTROLLED_SOURCES = [
    'location.search', 'location.hash', 'location.pathname',
    'URLSearchParams', 'searchParams', 'params', 'query',
    'req.params', 'req.query', 'req.body',
    'this.props.match.params', 'useParams', 'router.query',
    'getAttribute', 'dataset', 'data-'
]


@dataclass
class IDORCandidate:
    """Represents a potential IDOR vulnerability."""
    endpoint: str
    id_source: str
    id_variable: str
    http_method: str
    line: int
    context_code: str
    sensitive_resource: str
    has_auth_check: bool = False
    has_ownership_check: bool = False
    is_numeric_id: bool = False
    node: Optional[ASTNode] = None


class IDORDetector:
    """
    IDOR (Insecure Direct Object Reference) Detector.
    
    This is a HIGH-VALUE detector for bug bounty hunters.
    IDOR vulnerabilities are among the most common and impactful findings.
    
    Detection Strategy:
    1. Find API calls with dynamic path segments or ID parameters
    2. Trace where the ID/object reference comes from
    3. Check if it's user-controlled (URL, form input, etc.)
    4. Verify if there's ownership/authorization validation
    5. Flag if ID can be manipulated to access other users' data
    
    Key Patterns:
    - fetch(`/api/users/${userId}/data`)  -> Where does userId come from?
    - axios.get(`/orders/${orderId}`)     -> Can I access other orders?
    - DELETE /api/documents/{docId}       -> Ownership check?
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """
        Detect IDOR vulnerabilities in JavaScript code.
        
        Args:
            parsed_file: ParsedFile object or raw source code
        
        Returns:
            List of IDOR vulnerability findings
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
        
        if not ast:
            # Fallback to regex-based detection for unparseable code
            findings.extend(self._regex_detection(file_path))
            return findings
        
        # AST-based detection
        candidates = self._find_idor_patterns(ast)
        
        for candidate in candidates:
            # Skip if proper authorization is detected
            if candidate.has_ownership_check:
                continue
            
            finding = self._create_finding(candidate, file_path)
            finding = self._apply_three_gates(finding, candidate)
            findings.append(finding)
        
        # Also run regex detection for patterns AST might miss
        findings.extend(self._regex_detection(file_path))
        
        # Deduplicate by line number
        seen_lines = set()
        unique_findings = []
        for f in findings:
            if f.location and f.location.line_start not in seen_lines:
                seen_lines.add(f.location.line_start)
                unique_findings.append(f)
        
        logger.debug(f"Found {len(unique_findings)} IDOR vulnerabilities")
        return unique_findings
    
    def _find_idor_patterns(self, ast: Any) -> List[IDORCandidate]:
        """Find IDOR patterns in AST."""
        candidates: List[IDORCandidate] = []
        
        for node in self.parser.walk(ast):
            # Pattern 1: Template literals in API calls
            # fetch(`/api/users/${userId}`)
            if node.type == 'TemplateLiteral':
                candidate = self._analyze_template_literal(node)
                if candidate:
                    candidates.append(candidate)
            
            # Pattern 2: String concatenation for URLs
            # fetch('/api/users/' + userId)
            if node.type == 'BinaryExpression':
                if hasattr(node.node, 'operator') and node.node.operator == '+':
                    candidate = self._analyze_string_concat(node)
                    if candidate:
                        candidates.append(candidate)
            
            # Pattern 3: API call with dynamic path/params
            # axios.get('/api/users', { params: { id: userId } })
            if node.type == 'CallExpression':
                candidate = self._analyze_api_call(node)
                if candidate:
                    candidates.append(candidate)
        
        return candidates
    
    def _analyze_template_literal(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze template literal for IDOR pattern."""
        try:
            tl = node.node
            
            # Build the template string
            quasis = getattr(tl, 'quasis', [])
            expressions = getattr(tl, 'expressions', [])
            
            if not quasis or not expressions:
                return None
            
            # Reconstruct template to check if it looks like an API endpoint
            template_str = ''
            for i, quasi in enumerate(quasis):
                if hasattr(quasi, 'value') and hasattr(quasi.value, 'raw'):
                    template_str += quasi.value.raw
                if i < len(expressions):
                    template_str += '${EXPR}'
            
            # Check if it looks like an API path with dynamic segment
            if not self._is_api_path(template_str):
                return None
            
            # Check for sensitive resources
            sensitive_resource = self._identify_sensitive_resource(template_str)
            
            # Extract the expression being interpolated
            id_variables = []
            for expr in expressions:
                var_name = self.parser.get_identifier_name(expr)
                if var_name:
                    id_variables.append(var_name)
            
            if not id_variables:
                return None
            
            # Check if variable is user-controlled
            id_var = id_variables[0]
            is_user_controlled = self._is_user_controlled(id_var, node)
            
            if not is_user_controlled:
                return None
            
            # Get surrounding context
            lines = self.source_code.split('\n')
            start_line = max(0, node.line - 3)
            end_line = min(len(lines), node.line + 3)
            context = '\n'.join(lines[start_line:end_line])
            
            # Check for auth/ownership validation
            has_auth = self._has_auth_check(context)
            has_ownership = self._has_ownership_check(context, id_var)
            
            return IDORCandidate(
                endpoint=template_str,
                id_source='template_literal',
                id_variable=id_var,
                http_method=self._detect_http_method(context),
                line=node.line,
                context_code=context,
                sensitive_resource=sensitive_resource or 'unknown',
                has_auth_check=has_auth,
                has_ownership_check=has_ownership,
                is_numeric_id=self._is_numeric_id_pattern(id_var),
                node=node
            )
        except Exception as e:
            logger.debug(f"Error analyzing template literal: {e}")
            return None
    
    def _analyze_string_concat(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze string concatenation for IDOR pattern."""
        try:
            expr = node.node
            
            # Get the concatenated parts
            parts = self._flatten_binary_expr(expr)
            
            # Check if it looks like URL building
            url_part = None
            id_part = None
            
            for part in parts:
                if hasattr(part, 'type'):
                    if part.type == 'Literal' and hasattr(part, 'value'):
                        val = str(part.value)
                        if '/' in val or 'api' in val.lower():
                            url_part = val
                    elif part.type == 'Identifier':
                        id_part = part.name
            
            if not url_part or not id_part:
                return None
            
            if not self._is_api_path(url_part):
                return None
            
            sensitive_resource = self._identify_sensitive_resource(url_part)
            
            lines = self.source_code.split('\n')
            start_line = max(0, node.line - 3)
            end_line = min(len(lines), node.line + 3)
            context = '\n'.join(lines[start_line:end_line])
            
            return IDORCandidate(
                endpoint=url_part + '${' + id_part + '}',
                id_source='string_concat',
                id_variable=id_part,
                http_method=self._detect_http_method(context),
                line=node.line,
                context_code=context,
                sensitive_resource=sensitive_resource or 'unknown',
                has_auth_check=self._has_auth_check(context),
                has_ownership_check=self._has_ownership_check(context, id_part),
                is_numeric_id=self._is_numeric_id_pattern(id_part),
                node=node
            )
        except Exception as e:
            logger.debug(f"Error analyzing string concat: {e}")
            return None
    
    def _analyze_api_call(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze API call for IDOR pattern."""
        try:
            call = node.node
            callee_name = self.parser.get_callee_name(node)
            
            if not callee_name:
                return None
            
            # Check for common API call patterns - fix overly broad matching
            api_patterns = ['fetch', 'axios', 'ajax', 'http', 'request']
            callee_lower = callee_name.lower()
            is_api_call = any(
                callee_lower == p or callee_lower.endswith('.' + p)
                for p in api_patterns
            ) or any(
                p in callee_lower
                for p in ('http.get', 'http.post', 'request.get', 'request.post', 'api.')
            )
            if not is_api_call:
                return None
            
            args = getattr(call, 'arguments', [])
            if not args:
                return None
            
            # Analyze the URL argument
            first_arg = args[0]
            
            if hasattr(first_arg, 'type') and first_arg.type == 'TemplateLiteral':
                # Already handled by template literal analysis
                return None
            
            # Check for object with params
            if len(args) > 1:
                config_arg = args[1]
                if hasattr(config_arg, 'type') and config_arg.type == 'ObjectExpression':
                    params_candidate = self._check_params_object(config_arg, node)
                    if params_candidate:
                        return params_candidate
            
            return None
        except Exception as e:
            logger.debug(f"Error analyzing API call: {e}")
            return None
    
    def _check_params_object(self, obj_node: Any, parent_node: ASTNode) -> Optional[IDORCandidate]:
        """Check object for id/params that could be IDOR."""
        try:
            props = getattr(obj_node, 'properties', [])
            
            for prop in props:
                key = self.parser.get_identifier_name(getattr(prop, 'key', None))
                if key in ['params', 'data', 'body']:
                    value = getattr(prop, 'value', None)
                    if value and hasattr(value, 'type') and value.type == 'ObjectExpression':
                        # Check inner properties for ID fields
                        inner_props = getattr(value, 'properties', [])
                        for inner in inner_props:
                            inner_key = self.parser.get_identifier_name(getattr(inner, 'key', None))
                            if inner_key and ('id' in inner_key.lower() or 'uuid' in inner_key.lower()):
                                inner_value = getattr(inner, 'value', None)
                                if inner_value:
                                    var_name = self.parser.get_identifier_name(inner_value)
                                    if var_name and self._is_user_controlled(var_name, parent_node):
                                        lines = self.source_code.split('\n')
                                        context = lines[parent_node.line - 1] if parent_node.line <= len(lines) else ""
                                        
                                        return IDORCandidate(
                                            endpoint=f"API call with {inner_key} parameter",
                                            id_source='params_object',
                                            id_variable=var_name,
                                            http_method=self._detect_http_method(context),
                                            line=parent_node.line,
                                            context_code=context,
                                            sensitive_resource=inner_key,
                                            node=parent_node
                                        )
            return None
        except Exception as e:
            return None
    
    def _regex_detection(self, file_path: str) -> List[Finding]:
        """Fallback regex-based detection for common IDOR patterns."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        # Pattern: Dynamic API paths with variables
        patterns = [
            # Template literals with IDs
            (r'`[^`]*/(users?|accounts?|orders?|documents?|files?|profiles?)/\$\{([^}]+)\}[^`]*`', 
             'Template literal with dynamic ID'),
            # String concat with IDs
            (r"['\"][^'\"]*/(users?|accounts?|orders?)/['\"]?\s*\+\s*([a-zA-Z_][a-zA-Z0-9_]*)",
             'String concatenation with dynamic ID'),
            # URLSearchParams get with ID
            (r'(searchParams|URLSearchParams)[^;]*\.get\s*\(\s*[\'\"](id|user_?id|account_?id|order_?id)[\'\"]\s*\)',
             'URL parameter ID extraction'),
            # Direct ID from URL/query
            (r'(params|query)\s*\.\s*(id|userId|accountId|orderId|documentId)',
             'Direct ID from route/query params'),
        ]
        
        for i, line in enumerate(lines, 1):
            for pattern, desc in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Check if there's auth nearby
                    context_start = max(0, i - 5)
                    context_end = min(len(lines), i + 5)
                    context = '\n'.join(lines[context_start:context_end])
                    
                    if self._has_ownership_check(context, ''):
                        continue  # Skip if ownership check found
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.IDOR,
                        title=f"Potential IDOR: {desc}",
                        description=(
                            f"Detected pattern that may allow unauthorized access to resources. "
                            f"User-controlled ID parameter flows into API request without visible "
                            f"ownership validation. Verify server-side authorization."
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
                            "detection_method": "regex",
                            "pattern": desc,
                            "bounty_potential": "HIGH - IDOR is a common high-payout vulnerability"
                        }
                    ))
        
        return findings
    
    def _is_api_path(self, path: str) -> bool:
        """Check if string looks like an API endpoint."""
        api_indicators = ['/api/', '/v1/', '/v2/', '/graphql', '/rest/', '/users', '/accounts']
        return any(ind in path.lower() for ind in api_indicators) or path.startswith('/')
    
    def _identify_sensitive_resource(self, path: str) -> Optional[str]:
        """Identify which sensitive resource type the path accesses."""
        path_lower = path.lower()
        for resource, info in SENSITIVE_ENDPOINTS.items():
            if resource in path_lower:
                return resource
        return None
    
    def _is_user_controlled(self, var_name: str, node: ASTNode) -> bool:
        """Check if a variable comes from user-controlled source."""
        var_lower = var_name.lower()
        
        # Common user-controlled variable name patterns
        user_controlled_names = [
            'id', 'userid', 'user_id', 'accountid', 'account_id',
            'orderid', 'order_id', 'docid', 'doc_id', 'param',
            'routeid', 'route_id', 'slug', 'uuid'
        ]
        
        if any(pattern in var_lower for pattern in user_controlled_names):
            return True
        
        # Check surrounding code for user-controlled sources
        lines = self.source_code.split('\n')
        start = max(0, node.line - 10)
        end = min(len(lines), node.line + 5)
        context = '\n'.join(lines[start:end])
        
        for source in USER_CONTROLLED_SOURCES:
            if source in context and var_name in context:
                return True
        
        return False
    
    def _has_auth_check(self, context: str) -> bool:
        """Check if context contains authentication check."""
        auth_patterns = [
            'isAuthenticated', 'isLoggedIn', 'checkAuth', 'requireAuth',
            'authenticated', 'authorization', 'bearer', 'jwt', 'token',
            'session', 'currentUser', 'user.id'
        ]
        context_lower = context.lower()
        return any(p.lower() in context_lower for p in auth_patterns)
    
    def _has_ownership_check(self, context: str, id_var: str) -> bool:
        """Check if context validates resource ownership."""
        ownership_patterns = [
            'user.id ===', 'userId ===', 'user_id ===', 'currentUser.id',
            'req.user.id', 'session.user', 'owner', 'belongs', 'authorize',
            'canAccess', 'hasPermission', 'checkOwner', 'validateOwner',
            'isOwner', 'isAuthorized', '=== user.id', '=== userId',
            'forbidden', 'unauthorized'
        ]
        context_lower = context.lower()
        return any(p.lower() in context_lower for p in ownership_patterns)
    
    def _is_numeric_id_pattern(self, var_name: str) -> bool:
        """Check if variable name suggests numeric/sequential ID."""
        numeric_patterns = ['id', 'num', 'number', 'index', 'idx', 'count']
        var_lower = var_name.lower()
        return any(p in var_lower for p in numeric_patterns)
    
    def _detect_http_method(self, context: str) -> str:
        """Detect HTTP method from context."""
        methods = ['DELETE', 'PUT', 'PATCH', 'POST', 'GET']
        context_upper = context.upper()
        for method in methods:
            if method in context_upper:
                return method
        return 'GET'
    
    def _flatten_binary_expr(self, node: Any, parts: List = None) -> List[Any]:
        """Flatten nested binary expressions."""
        if parts is None:
            parts = []
        
        if not hasattr(node, 'type'):
            return parts
        
        if node.type == 'BinaryExpression' and hasattr(node, 'operator') and node.operator == '+':
            self._flatten_binary_expr(getattr(node, 'left', None), parts)
            self._flatten_binary_expr(getattr(node, 'right', None), parts)
        else:
            parts.append(node)
        
        return parts
    
    def _create_finding(self, candidate: IDORCandidate, file_path: str) -> Finding:
        """Create a finding from an IDOR candidate."""
        severity = Severity.HIGH
        if candidate.sensitive_resource in SENSITIVE_ENDPOINTS:
            severity = SENSITIVE_ENDPOINTS[candidate.sensitive_resource]['severity']
        
        # Increase severity for DELETE/PUT methods (more impactful)
        if candidate.http_method in ['DELETE', 'PUT', 'PATCH']:
            if severity == Severity.HIGH:
                severity = Severity.CRITICAL
            elif severity == Severity.MEDIUM:
                severity = Severity.HIGH
        
        description = (
            f"Potential IDOR vulnerability detected. "
            f"The variable `{candidate.id_variable}` appears to be user-controlled and is used "
            f"to access `{candidate.sensitive_resource}` resources via `{candidate.http_method}` request. "
        )
        
        if not candidate.has_ownership_check:
            description += "No ownership validation detected in surrounding code. "
        
        if candidate.is_numeric_id:
            description += "Numeric/sequential IDs are easily enumerable. "
        
        description += (
            "\n\n**Exploitation Steps:**\n"
            "1. Authenticate as User A\n"
            "2. Capture the request with target ID\n"
            "3. Change ID to another user's resource ID\n"
            "4. Verify if unauthorized access is granted\n\n"
            "**Bounty Tip:** Test with horizontal (same role) and vertical (different role) escalation."
        )
        
        return Finding(
            vulnerability_type=VulnerabilityType.IDOR,
            title=f"IDOR: {candidate.http_method} {candidate.endpoint}",
            description=description,
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.context_code[:300]
            ),
            metadata={
                "idor_type": candidate.id_source,
                "id_variable": candidate.id_variable,
                "http_method": candidate.http_method,
                "sensitive_resource": candidate.sensitive_resource,
                "has_auth_check": candidate.has_auth_check,
                "has_ownership_check": candidate.has_ownership_check,
                "is_enumerable": candidate.is_numeric_id,
                "bounty_potential": "HIGH - IDOR findings typically receive $500-$50,000+"
            }
        )
    
    def _apply_three_gates(self, finding: Finding, candidate: IDORCandidate) -> Finding:
        """Apply three-gate validation to IDOR finding."""
        
        # Gate 1: Pattern Detection (higher confidence for clear patterns)
        pattern_score = 0.8
        if candidate.is_numeric_id:
            pattern_score = 0.9  # Numeric IDs are more exploitable
        if candidate.http_method in ['DELETE', 'PUT']:
            pattern_score = 0.95  # Destructive operations are higher impact
        
        finding.ast_score = pattern_score
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: IDOR Pattern",
            passed=True,
            score=pattern_score,
            details=f"User-controlled {candidate.id_variable} in {candidate.http_method} request",
            evidence={
                "variable": candidate.id_variable,
                "method": candidate.http_method,
                "resource": candidate.sensitive_resource
            }
        ))
        
        # Gate 2: Context Check
        context_score = 1.0
        if candidate.has_auth_check:
            context_score -= 0.2
        if candidate.has_ownership_check:
            context_score -= 0.5
        
        finding.context_score = context_score
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Access Control Check",
            passed=context_score > 0.5,
            score=context_score,
            details="Checking for ownership/authorization validation",
            evidence={
                "has_auth": candidate.has_auth_check,
                "has_ownership": candidate.has_ownership_check
            }
        ))
        
        # Gate 3: Exploitability
        exploit_score = 0.85
        if candidate.is_numeric_id:
            exploit_score = 0.95  # Easy to enumerate
        
        finding.exploit_score = exploit_score
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=exploit_score,
            details="IDOR exploitation is straightforward if server lacks validation"
        ))
        
        return finding
