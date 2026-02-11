"""
Unreferenced Hunter - Bug Bounty Gold Module

This module focuses on finding HIDDEN vulnerabilities that typical scanners miss:
1. Orphaned Endpoints - API routes defined but never called (developer test routes)
2. Hardcoded Secrets in Comments - Credentials hidden in TODO/debug comments
3. Dead Code Analysis - Functions defined but never called
4. Debug/Test Artifacts - Leftover debugging code

These are prime targets for bug bounty hunters because developers often forget
about test code, commented-out credentials, and unused endpoints.
"""

import logging
import re
from typing import Dict, List, Set, Any, Tuple, Optional
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


@dataclass
class OrphanedEndpoint:
    """Represents a potentially unreferenced API endpoint."""
    route: str
    line: int
    context: str  # Surrounding code context
    method: Optional[str] = None  # GET, POST, etc.
    confidence: float = 0.8
    reason: str = ""


@dataclass
class CommentSecret:
    """Represents a potential secret found in a comment."""
    secret_type: str
    value: str
    line: int
    context: str
    severity: str
    is_commented_out: bool = True  # vs actually in a string


@dataclass
class DeadCode:
    """Represents potentially dead/unreferenced code."""
    name: str
    code_type: str  # function, variable, class
    line: int
    context: str
    

# Patterns for API route detection in strings
API_ROUTE_PATTERNS = [
    # REST-style routes
    (r'["\'/`]/api/v?\d*/?\w+/?["\'/`]', "REST API route"),
    (r'["\'/`]/v\d+/\w+/?["\'/`]', "Versioned API route"),
    (r'["\'/`]/internal/\w+/?["\'/`]', "Internal API route"),
    (r'["\'/`]/admin/\w+/?["\'/`]', "Admin API route"),
    (r'["\'/`]/debug/\w+/?["\'/`]', "Debug API route"),
    (r'["\'/`]/test/\w+/?["\'/`]', "Test API route"),
    (r'["\'/`]/dev/\w+/?["\'/`]', "Dev API route"),
    (r'["\'/`]/private/\w+/?["\'/`]', "Private API route"),
    (r'["\'/`]/hidden/\w+/?["\'/`]', "Hidden API route"),
    (r'["\'/`]/_\w+/?["\'/`]', "Underscore-prefixed route"),
    
    # GraphQL endpoints
    (r'["\'/`]/graphql/?["\'/`]', "GraphQL endpoint"),
    (r'["\'/`]/gql/?["\'/`]', "GraphQL endpoint"),
    
    # Common sensitive endpoints
    (r'["\'/`]/auth/\w+/?["\'/`]', "Auth endpoint"),
    (r'["\'/`]/login/?["\'/`]', "Login endpoint"),
    (r'["\'/`]/register/?["\'/`]', "Register endpoint"),
    (r'["\'/`]/reset-?password/?["\'/`]', "Password reset endpoint"),
    (r'["\'/`]/upload/?["\'/`]', "Upload endpoint"),
    (r'["\'/`]/export/?["\'/`]', "Export endpoint"),
    (r'["\'/`]/import/?["\'/`]', "Import endpoint"),
    (r'["\'/`]/webhook/?["\'/`]', "Webhook endpoint"),
    (r'["\'/`]/callback/?["\'/`]', "Callback endpoint"),
]

# Patterns for HTTP client calls (fetch, axios, etc.)
HTTP_CLIENT_PATTERNS = [
    r'fetch\s*\(\s*["\'/`]([^"\'`]+)["\'/`]',
    r'axios\s*\.\s*\w+\s*\(\s*["\'/`]([^"\'`]+)["\'/`]',
    r'axios\s*\(\s*\{\s*url\s*:\s*["\'/`]([^"\'`]+)["\'/`]',
    r'\$\s*\.\s*ajax\s*\(\s*\{[^}]*url\s*:\s*["\'/`]([^"\'`]+)["\'/`]',
    r'\$\s*\.\s*(get|post|put|delete)\s*\(\s*["\'/`]([^"\'`]+)["\'/`]',
    r'\.open\s*\(\s*["\'\w]+\s*,\s*["\'/`]([^"\'`]+)["\'/`]',
    r'request\s*\(\s*["\'/`]([^"\'`]+)["\'/`]',
    r'http\s*\.\s*\w+\s*\(\s*["\'/`]([^"\'`]+)["\'/`]',
]

# Patterns for secrets in comments
COMMENT_SECRET_PATTERNS = [
    # API Keys in comments
    (r'//[^\n]*(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?', 
     "API Key", "high"),
    (r'/\*[^*]*(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?[^*]*\*/',
     "API Key", "high"),
    
    # Passwords in comments
    (r'//[^\n]*(?:password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{4,})["\']?',
     "Password", "critical"),
    (r'/\*[^*]*(?:password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{4,})["\']?[^*]*\*/',
     "Password", "critical"),
    
    # Tokens in comments
    (r'//[^\n]*(?:token|secret|auth)\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{16,})["\']?',
     "Token/Secret", "high"),
    (r'/\*[^*]*(?:token|secret|auth)\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{16,})["\']?[^*]*\*/',
     "Token/Secret", "high"),
    
    # AWS credentials in comments
    (r'//[^\n]*(AKIA[0-9A-Z]{16})', "AWS Access Key", "critical"),
    (r'/\*[^*]*(AKIA[0-9A-Z]{16})[^*]*\*/', "AWS Access Key", "critical"),
    
    # Slack tokens in comments
    (r'//[^\n]*(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)',
     "Slack Token", "critical"),
    
    # GitHub tokens in comments
    (r'//[^\n]*(gh[ps]_[a-zA-Z0-9]{36})', "GitHub Token", "critical"),
    
    # Generic "commented out" variable assignments
    (r'//\s*(?:const|let|var)\s+\w*(?:key|token|secret|password|auth|credential)\w*\s*=\s*["\']([^"\']+)["\']',
     "Commented-out credential", "high"),
    
    # TODO/FIXME with credentials
    (r'//\s*(?:TODO|FIXME|XXX|HACK)[^\n]*(?:key|token|secret|password)[^\n]*[:=]\s*["\']?([^\s"\']{8,})["\']?',
     "TODO with credential", "high"),
    
    # Test credentials
    (r'//[^\n]*(?:test|demo|sample|example)[^\n]*(?:password|key|token)\s*[:=]\s*["\']?([^\s"\']{4,})["\']?',
     "Test credential", "medium"),
]

# Debug/test artifact patterns
DEBUG_ARTIFACT_PATTERNS = [
    (r'console\s*\.\s*log\s*\([^)]*(?:password|token|key|secret|auth|credential)[^)]*\)',
     "Console log with sensitive data"),
    (r'debugger\s*;?', "Debugger statement"),
    (r'alert\s*\([^)]*(?:password|token|key|secret)[^)]*\)', "Alert with sensitive data"),
    (r'//\s*debug\s*:', "Debug comment"),
    (r'//\s*TODO:\s*remove', "TODO remove comment"),
    (r'//\s*HACK\s*:', "Hack comment"),
    (r'if\s*\(\s*(?:true|false)\s*\)', "Hardcoded boolean condition"),
    (r'if\s*\(\s*1\s*\)', "Hardcoded truthy condition"),
]


class UnreferencedHunter:
    """
    Hunts for hidden vulnerabilities that typical scanners miss.
    
    Target areas:
    1. Orphaned Endpoints - API routes in strings that are never fetched
    2. Comment Secrets - Credentials in comments (forgotten/debug)
    3. Dead Code - Functions that are never called
    4. Debug Artifacts - Leftover debugging code
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        self.orphaned_endpoints: List[OrphanedEndpoint] = []
        self.comment_secrets: List[CommentSecret] = []
        self.dead_code: List[DeadCode] = []
        self.debug_artifacts: List[Tuple[str, int, str]] = []
        
    def analyze(self, source_code: str, ast: Any = None) -> Dict[str, Any]:
        """
        Perform comprehensive unreferenced/hidden vulnerability analysis.
        
        Args:
            source_code: JavaScript source code
            ast: Optional pre-parsed AST
            
        Returns:
            Dictionary with all findings
        """
        self.source_code = source_code
        self.orphaned_endpoints = []
        self.comment_secrets = []
        self.dead_code = []
        self.debug_artifacts = []
        
        # Parse AST if not provided
        if ast is None:
            ast = self.parser.parse(source_code)
        
        # Run all analyses
        self._find_orphaned_endpoints()
        self._find_comment_secrets()
        self._find_debug_artifacts()
        
        if ast:
            self._find_dead_code(ast)
        
        return {
            'orphaned_endpoints': self.orphaned_endpoints,
            'comment_secrets': self.comment_secrets,
            'dead_code': self.dead_code,
            'debug_artifacts': self.debug_artifacts,
            'summary': {
                'orphaned_endpoints_count': len(self.orphaned_endpoints),
                'comment_secrets_count': len(self.comment_secrets),
                'dead_code_count': len(self.dead_code),
                'debug_artifacts_count': len(self.debug_artifacts),
            }
        }
    
    def _find_orphaned_endpoints(self) -> None:
        """
        Find API endpoints defined in strings but never called via HTTP clients.
        
        These are often developer test routes, internal APIs, or forgotten endpoints
        that may have security issues.
        """
        lines = self.source_code.split('\n')
        
        # Step 1: Extract all route-like strings
        all_routes: Dict[str, Tuple[int, str]] = {}  # route -> (line, context)
        
        for line_num, line in enumerate(lines, 1):
            for pattern, description in API_ROUTE_PATTERNS:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    route = match.group(0).strip('"\'`/')
                    # Clean up the route
                    route = '/' + route.strip('/')
                    all_routes[route] = (line_num, description)
        
        # Step 2: Find all routes actually called via HTTP clients
        called_routes: Set[str] = set()
        
        for pattern in HTTP_CLIENT_PATTERNS:
            matches = re.finditer(pattern, self.source_code, re.IGNORECASE)
            for match in matches:
                # Get the URL from the appropriate group
                groups = match.groups()
                url = groups[-1] if groups else ""
                if url:
                    # Normalize the URL
                    url = '/' + url.strip('/')
                    called_routes.add(url)
                    # Also add without trailing path params
                    base_url = re.sub(r'/:\w+', '', url)
                    called_routes.add(base_url)
        
        # Step 3: Find orphaned routes (defined but not called)
        for route, (line_num, description) in all_routes.items():
            # Check if any called route matches (partial matching for dynamic routes)
            is_called = False
            route_base = re.sub(r'/:\w+', '', route)
            route_base = re.sub(r'/\d+', '/#', route_base)
            
            for called in called_routes:
                called_base = re.sub(r'/\d+', '/#', called)
                if route_base in called_base or called_base in route_base:
                    is_called = True
                    break
            
            if not is_called:
                context = lines[max(0, line_num - 2):min(len(lines), line_num + 2)]
                
                # Determine severity based on route type
                severity_keywords = ['admin', 'internal', 'debug', 'test', 'dev', 'private', 'hidden']
                confidence = 0.7
                reason = description
                
                for keyword in severity_keywords:
                    if keyword in route.lower():
                        confidence = 0.9
                        reason = f"SUSPICIOUS: {description} contains '{keyword}'"
                        break
                
                self.orphaned_endpoints.append(OrphanedEndpoint(
                    route=route,
                    line=line_num,
                    context='\n'.join(context),
                    confidence=confidence,
                    reason=reason
                ))
    
    def _find_comment_secrets(self) -> None:
        """
        Find secrets and credentials hidden in comments.
        
        Developers often:
        1. Comment out credentials when switching environments
        2. Leave TODO comments with test credentials
        3. Add debug comments with API keys
        
        These are prime targets for attackers.
        """
        lines = self.source_code.split('\n')
        
        for pattern, secret_type, severity in COMMENT_SECRET_PATTERNS:
            matches = re.finditer(pattern, self.source_code, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                # Find line number
                start_pos = match.start()
                line_num = self.source_code[:start_pos].count('\n') + 1
                
                # Extract the secret value
                groups = match.groups()
                secret_value = groups[0] if groups else match.group(0)
                
                # Get context
                context_lines = lines[max(0, line_num - 2):min(len(lines), line_num + 2)]
                
                # Skip if it looks like a placeholder
                placeholder_patterns = [
                    r'^(your|my|xxx|abc|test|demo|sample|example|placeholder|insert)',
                    r'^[*]+$',
                    r'^\.{3,}$',
                    r'^<.*>$',
                ]
                is_placeholder = any(
                    re.match(p, secret_value, re.IGNORECASE) 
                    for p in placeholder_patterns
                )
                
                if not is_placeholder and len(secret_value) >= 4:
                    self.comment_secrets.append(CommentSecret(
                        secret_type=secret_type,
                        value=self._mask_secret(secret_value),
                        line=line_num,
                        context='\n'.join(context_lines),
                        severity=severity,
                        is_commented_out=True
                    ))
    
    def _mask_secret(self, secret: str) -> str:
        """Mask a secret value for safe display."""
        if len(secret) <= 8:
            return secret[:2] + '*' * (len(secret) - 2)
        return secret[:4] + '*' * (len(secret) - 8) + secret[-4:]
    
    def _find_debug_artifacts(self) -> None:
        """
        Find leftover debugging code and test artifacts.
        
        These indicate:
        1. Code may not have been properly reviewed
        2. There may be test bypasses or debug endpoints
        3. Sensitive data may be logged
        """
        lines = self.source_code.split('\n')
        
        for pattern, description in DEBUG_ARTIFACT_PATTERNS:
            matches = re.finditer(pattern, self.source_code, re.IGNORECASE)
            for match in matches:
                start_pos = match.start()
                line_num = self.source_code[:start_pos].count('\n') + 1
                
                context_lines = lines[max(0, line_num - 1):min(len(lines), line_num + 2)]
                
                self.debug_artifacts.append((
                    description,
                    line_num,
                    '\n'.join(context_lines)
                ))
    
    def _find_dead_code(self, ast: Any) -> None:
        """
        Find functions and variables that are defined but never used.
        
        Dead code can hide:
        1. Forgotten test functions with security bypasses
        2. Old vulnerable implementations
        3. Debug/admin functions
        """
        if not ast:
            return
        
        # Track all defined functions
        defined_functions: Dict[str, Tuple[ASTNode, int]] = {}
        
        # Track all function calls
        called_functions: Set[str] = set()
        
        for node in self.parser.walk(ast):
            # Track function definitions
            if node.type == 'FunctionDeclaration':
                id_node = self.parser.get_node_field(node, 'id') or self.parser.get_node_field(node, 'name')
                if id_node:
                    name = self.parser.get_identifier_name(id_node)
                    if name:
                        defined_functions[name] = (node, node.line)
            
            # Track function calls
            elif node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee:
                    # Handle method calls (obj.method)
                    parts = callee.split('.')
                    called_functions.add(callee)
                    called_functions.add(parts[-1])  # Just the method name
        
        # Find unused functions
        for func_name, (node, line_num) in defined_functions.items():
            if func_name not in called_functions:
                # Check if it looks suspicious
                suspicious_keywords = ['test', 'debug', 'admin', 'backdoor', 'bypass', 'hack', 'temp']
                is_suspicious = any(kw in func_name.lower() for kw in suspicious_keywords)
                
                context = node.get_source(self.source_code) if hasattr(node, 'get_source') else ""
                
                self.dead_code.append(DeadCode(
                    name=func_name,
                    code_type='function',
                    line=line_num,
                    context=context[:200] + '...' if len(context) > 200 else context
                ))
    
    def get_high_value_findings(self) -> Dict[str, Any]:
        """
        Get only the high-value findings for bug bounty.
        
        Filters out low-confidence and common false positives.
        """
        return {
            'orphaned_endpoints': [
                e for e in self.orphaned_endpoints 
                if e.confidence >= 0.8
            ],
            'comment_secrets': [
                s for s in self.comment_secrets 
                if s.severity in ('high', 'critical')
            ],
            'dead_code': [
                d for d in self.dead_code 
                if any(kw in d.name.lower() for kw in 
                       ['test', 'debug', 'admin', 'bypass', 'hack'])
            ],
            'debug_artifacts': self.debug_artifacts,  # All are relevant
        }
