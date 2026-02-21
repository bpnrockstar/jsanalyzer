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
        Detect IDOR vulnerabilities in JavaScript code using AST and Taint analysis.
        
        Args:
            parsed_file: ParsedFile object
        
        Returns:
            List of IDOR vulnerability findings
        """
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'url', None) or getattr(parsed_file, 'file_path', 'unknown')
            ast = parsed_file.ast
        else:
            # Should not happen in strict AST mode, but handle gracefully
            return []
        
        findings: List[Finding] = []
        
        if not ast:
            return findings

        # Initialize Taint Validator
        from jsanalyzer.analysis.taint_validator import TaintValidator
        try:
            self._taint = TaintValidator(parsed_file)
        except Exception:
            self._taint = None
        
        # AST-based detection
        candidates = self._find_idor_patterns(ast)
        
        for candidate in candidates:
            # Skip if proper authorization is detected
            if candidate.has_ownership_check:
                continue
            
            finding = self._create_finding(candidate, file_path)
            finding = self._apply_three_gates(finding, candidate)
            findings.append(finding)
        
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
        
        # Walk AST once
        for node in self.parser.walk(ast):
            # Pattern 1: Template literals in API calls
            # fetch(`/api/users/${userId}`)
            if node.type == 'TemplateLiteral':
                candidate = self._analyze_template_literal(node)
                if candidate:
                    candidates.append(candidate)
            
            # Pattern 2: String concatenation for URLs
            # fetch('/api/users/' + userId)
            elif node.type == 'BinaryExpression':
                # Check for + operator
                operator = getattr(node, 'operator', None)
                if not operator and hasattr(node, 'children'):
                    # Tree-sitter might have operator as child or field
                     pass # handled by structure check implies concatenation usually for strings
                
                # Simplified check for binary expression string concat
                candidate = self._analyze_string_concat(node)
                if candidate:
                     candidates.append(candidate)
            
            # Pattern 3: API call with dynamic path/params
            # axios.get('/api/users', { params: { id: userId } })
            elif node.type == 'CallExpression':
                candidate = self._analyze_api_call(node)
                if candidate:
                    candidates.append(candidate)
        
        return candidates

    def _is_user_controlled(self, var_name: str, node: ASTNode) -> bool:
        """
        Check if a variable comes from user-controlled source.
        Uses TaintValidator if available, otherwise strict source checks.
        """
        # 1. Check Taint Analysis (Primary)
        if self._taint:
            line = getattr(node, 'line', 0)
            if line and self._taint.has_user_input_flow(line):
                return True
                
        # 2. Check known user-controlled variable names (Secondary/Heuristic)
        # Verify strict source context if possible
        var_lower = var_name.lower()
        
        # Distinct high-risk ID variable names
        user_controlled_names = [
            'req.params', 'req.query', 'req.body', 
            'params.id', 'query.id', 'body.id',
            'orderId', 'userId', 'accountId', 'docId', 'fileId'
        ]
        
        # If the variable name itself strongly implies an ID from params/query
        # Use word boundary matching to avoid false positives like 'queryBuilder', 'bodyParser'
        import re
        for src in ['params', 'query', 'body']:
            pattern = r'\b' + re.escape(src) + r'\b|\b' + re.escape(src) + r'\.'
            if re.search(pattern, var_lower):
                return True

        if any(name.lower() == var_lower for name in user_controlled_names):
             # Check if we can find origin (simple AST lookup)? 
             # For now, trust high-entropy names if in API context
             return True

        return False

    def _is_api_path(self, path: str) -> bool:
        """Heuristically check if a string looks like an API path."""
        path_lower = path.lower()
        # Common API path indicators
        if any(p in path_lower for p in ['/api/', '/v1/', '/v2/', '/rest/', '/graphql']):
            return True
        # Check if it starts with a known sensitive endpoint
        for endpoint_key in SENSITIVE_ENDPOINTS.keys():
            if f'/{endpoint_key}' in path_lower:
                return True
        return False

    def _identify_sensitive_resource(self, path: str) -> Optional[str]:
        """Identify a sensitive resource from an API path."""
        path_lower = path.lower()
        for resource, data in SENSITIVE_ENDPOINTS.items():
            # Look for /resource/ or /resource (at end)
            if f'/{resource}/' in path_lower or path_lower.endswith(f'/{resource}'):
                return resource
        return None

    def _analyze_template_literal(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze template literal for IDOR pattern."""
        try:
            # Extract simple parts for heuristic check
            source = self.parser.get_node_text(node)
            if not source or '${' not in source:
                 return None

            is_sql = any(k in source.upper() for k in ['SELECT ', 'INSERT ', 'UPDATE ', 'DELETE ', 'FROM ', 'WHERE '])
            if not is_sql and not self._is_api_path(source):
                return None
            
            sensitive_resource = self._identify_sensitive_resource(source)
            if not sensitive_resource and is_sql:
                sensitive_resource = 'database_record'
            
            # Extract variables inside ${...}
            id_variables = []
            
            # Robust extraction: Walk the children
            for child in self.parser.walk(node):
                 if child.type in ['Identifier', 'identifier']:
                      name = self.parser.get_node_text(child)
                      if name and name not in id_variables:
                           id_variables.append(name)
            
            if not id_variables:
                return None
            
            # Check candidates
            for id_var in id_variables:
                is_ctrl = self._is_user_controlled(id_var, node)
                if is_ctrl:
                    # Get surrounding context (Expanded window)
                    lines = self.source_code.split('\n')
                    start_line = max(0, node.line - 10)
                    end_line = min(len(lines), node.line + 5)
                    context = '\n'.join(lines[start_line:end_line])
                    
                    return IDORCandidate(
                        endpoint=source,
                        id_source='template_literal',
                        id_variable=id_var,
                        http_method=self._detect_http_method(context),
                        line=node.line,
                        context_code=context,
                        sensitive_resource=sensitive_resource or 'unknown',
                        has_auth_check=self._has_auth_check(context),
                        has_ownership_check=self._has_ownership_check(context, id_var),
                        is_numeric_id=self._is_numeric_id_pattern(id_var),
                        node=node
                    )
            return None
        except Exception:
            return None
    
    def _analyze_string_concat(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze string concatenation for IDOR pattern."""
        try:
            # Flatten binary expression to find "string" + "var"
            # This requires a helper or recursive walk
            
            # Simple check: left is string literal, right is identifier (or vice versa)
            left = getattr(node, 'left', None)
            right = getattr(node, 'right', None)
            
            if not left or not right:
                # Tree-sitter children check
                if hasattr(node, 'children') and len(node.children) == 3:
                     # left op right
                     left = node.children[0]
                     right = node.children[2]
            
            url_part = ""
            id_part = ""
            
            # Check Left
            left_text = self.parser.get_node_text(left)
            if self._is_api_path(left_text):
                url_part = left_text
            
            # Check Right (Identifier)
            if getattr(right, 'type', '') == 'Identifier' or getattr(right, 'type', '') == 'identifier':
                id_part = self.parser.get_node_text(right)
            
            if url_part and id_part:
                is_ctrl = self._is_user_controlled(id_part, node)
                if is_ctrl:
                     lines = self.source_code.split('\n')
                     start_line = max(0, node.line - 10)
                     end_line = min(len(lines), node.line + 5)
                     context = '\n'.join(lines[start_line:end_line])
                     
                     return IDORCandidate(
                        endpoint=url_part + ' + ' + id_part,
                        id_source='string_concat',
                        id_variable=id_part,
                        http_method=self._detect_http_method(context),
                        line=node.line,
                        context_code=context,
                        sensitive_resource=self._identify_sensitive_resource(url_part) or 'unknown',
                        has_auth_check=self._has_auth_check(context),
                        has_ownership_check=self._has_ownership_check(context, id_part),
                        is_numeric_id=self._is_numeric_id_pattern(id_part),
                        node=node
                    )
            return None
        except Exception:
            return None

    def _analyze_api_call(self, node: ASTNode) -> Optional[IDORCandidate]:
        """Analyze API call for IDOR pattern."""
        try:
            # Check callee
            callee_name = self.parser.get_callee_name(node)
            if not callee_name:
                return None
            
            # Common High-Risk Patterns
            # 1. ORM methods: User.findById(req.params.id)
            # 2. SQL queries: db.query(`... WHERE id = ${id}`)
            # 3. HTTP clients: fetch('/api/' + id)
            
            api_patterns = [
                'fetch', 'axios', 'http', 'request', 
                'findById', 'findOne', 'findByPk', 'query', 'execute',
                'get', 'post', 'put', 'delete', 'patch'
            ]
            
            if not any(p in callee_name for p in api_patterns):
                return None

            args = self.parser.get_call_arguments(node)
            if not args:
                return None

            # Check 1st argument (usually ID or Query)
            arg0 = args[0]
            
            # Case A: ORM Call -> findById(tainted_var)
            if 'findById' in callee_name or 'findByPk' in callee_name:
                # If arg0 is a tainted variable
                arg_text = self.parser.get_node_text(arg0)
                if self._is_user_controlled(arg_text, node):
                     return self._create_idor_candidate(node, arg_text, "ORM Method Call", callee_name)

            # Case B: SQL Query -> db.query("... " + id) or db.query(`... ${id}`)
            if 'query' in callee_name or 'execute' in callee_name:
                # If arg0 is a template literal or binary expression, it's already caught by other handlers!
                # We only need to catch direct variable usage if that happens (less common for string queries)
                pass 

            # Case C: HTTP Client -> fetch(url)
            # Caught by Template/Binary checks usually. 
            # But what if fetch(user_input_url)?
            if any(c in callee_name for c in ['fetch', 'axios', 'http', 'request']):
                 arg_text = self.parser.get_node_text(arg0)
                 if self._is_user_controlled(arg_text, node):
                      # This is SSRF/IDOR mix, but if it points to sensitive endpoint...
                      return self._create_idor_candidate(node, arg_text, "Direct URL Taint", callee_name)

            return None
        except Exception as e:
            return None

    def _create_idor_candidate(self, node: ASTNode, var_name: str, source_type: str, resource: str) -> IDORCandidate:
         lines = self.source_code.split('\n')
         start_line = max(0, node.line - 10)
         end_line = min(len(lines), node.line + 5)
         context = '\n'.join(lines[start_line:end_line])
         
         return IDORCandidate(
            endpoint=resource,
            id_source=source_type,
            id_variable=var_name,
            http_method=self._detect_http_method(context),
            line=node.line,
            context_code=context,
            sensitive_resource=resource,
            has_auth_check=self._has_auth_check(context),
            has_ownership_check=self._has_ownership_check(context, var_name),
            is_numeric_id=self._is_numeric_id_pattern(var_name),
            node=node
        )


    def _regex_detection(self, file_path: str) -> List[Finding]:
        """Removed: Regex detection is no longer supported."""
        return []

    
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
            'forbidden', 'unauthorized', '!=='
        ]
        
        # Check if any line in context contains BOTH the id_var AND an ownership pattern
        # This reduces false positives where an auth check exists but for a different variable
        for line in context.split('\n'):
            line_lower = line.lower()
            if id_var.lower() in line_lower:
                if any(p.lower() in line_lower for p in ownership_patterns):
                    return True
                    
        return False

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
