"""
React Framework Security Detector (Phase 16)
============================================
Detects React-specific vulnerabilities:
- Context API privilege escalation
- dangerouslySetInnerHTML XSS
- useEffect dependency bugs leading to stale closures
- Props drilling security state
- React Router auth bypass
"""

import logging
import re
from typing import List, Dict, Any, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


class ReactSecurityDetector:
    """Detects React framework-specific security vulnerabilities."""
    
    def __init__(self):
        self.parser = ASTParser()
        
    def detect(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """Main detection entry point."""
        source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', 'unknown') or getattr(parsed_file, 'url', 'unknown')
        
        findings = []
        
        # Parse AST
        ast = self.parser.parse(source_code, tolerant=True)
        
        if ast:
            findings.extend(self._detect_context_api_vulns(ast, source_code, file_path))
            findings.extend(self._detect_dangerous_inner_html(ast, source_code, file_path))
            findings.extend(self._detect_useeffect_bugs(ast, source_code, file_path))
            findings.extend(self._detect_props_security_state(ast, source_code, file_path))
            findings.extend(self._detect_react_router_bypass(ast, source_code, file_path))
        
        return findings
    
    def _detect_context_api_vulns(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect React Context API privilege escalation.
        
        Pattern: Security state (isAdmin, role) in Context without server validation
        """
        findings = []
        
        # Find Context creation patterns
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee_name = self.parser.get_callee_name(node)
                
                if callee_name and 'createContext' in callee_name:
                    # Extract context value
                    args = self.parser.get_call_arguments(node)
                    if args:
                        arg_text = self.parser.get_node_text(args[0])
                        
                        # Check for security-sensitive default values
                        security_patterns = [
                            r'isAdmin\s*:\s*true',
                            r'role\s*:\s*[\'"]admin[\'"]',
                            r'isAuthenticated\s*:\s*true',
                            r'permissions\s*:\s*\[',
                            r'canEdit\s*:\s*true',
                            r'canDelete\s*:\s*true'
                        ]
                        
                        for pattern in security_patterns:
                            if re.search(pattern, arg_text):
                                line = node.start_point[0] + 1
                                
                                findings.append(Finding(
                                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                                    title='React Context API Privilege Escalation',
                                    description=(
                                        'Security state stored in React Context without server validation.\n\n'
                                        '**Risk**: Attackers can modify Context values via React DevTools or code injection.\n'
                                        '**Pattern**: Security flags (isAdmin, role, permissions) in Context.\n\n'
                                        '**Attack Scenario**:\n'
                                        '1. Open React DevTools in browser\n'
                                        '2. Find AuthContext/UserContext provider\n'
                                        '3. Modify context value: `setContext({isAdmin: true})`\n'
                                        '4. Bypass client-side authorization checks\n\n'
                                        '**Remediation**: Always verify permissions server-side.'
                                    ),
                                    severity=Severity.HIGH,
                                    source_url=file_path,
                                    location=Location(file_path, line, line, arg_text[:200]),
                                    metadata={
                                        'framework': 'React',
                                        'vulnerability_class': 'Context API Privilege Escalation',
                                        'cwe': 'CWE-639',
                                        'owasp': 'A01:2021 - Broken Access Control',
                                        'react_pattern': 'createContext',
                                        'matched_pattern': pattern
                                    }
                                ))
        
        return findings
    
    def _detect_dangerous_inner_html(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect dangerouslySetInnerHTML with user input.
        
        Pattern: dangerouslySetInnerHTML={{__html: userInput}}
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('Property', 'property', 'JSXAttribute', 'jsx_attribute'):
                # Check if property name is dangerouslySetInnerHTML
                key_node = node.child_by_field_name('key') or node.child_by_field_name('name')
                if key_node:
                    key_text = self.parser.get_node_text(key_node)
                    
                    if 'dangerouslySetInnerHTML' in key_text:
                        value_node = node.child_by_field_name('value')
                        if value_node:
                            value_text = self.parser.get_node_text(value_node)
                            
                            # Check for user-controlled sources
                            user_sources = [
                                r'props\.',
                                r'location\.',
                                r'URLSearchParams',
                                r'window\.name',
                                r'req\.body',
                                r'req\.query',
                                r'req\.params',
                                r'useState\(',
                                r'formData'
                            ]
                            
                            for source_pattern in user_sources:
                                if re.search(source_pattern, value_text):
                                    line = node.start_point[0] + 1
                                    
                                    findings.append(Finding(
                                        vulnerability_type=VulnerabilityType.DOM_XSS,
                                        title='React dangerouslySetInnerHTML XSS',
                                        description=(
                                            'dangerouslySetInnerHTML used with user-controlled data.\n\n'
                                            '**Risk**: Direct XSS vulnerability - no sanitization applied.\n'
                                            '**User-controlled source**: Detected pattern suggesting user input.\n\n'
                                            '**Attack Scenario**:\n'
                                            '1. User submits: `<img src=x onerror=alert(document.cookie)>`\n'
                                            '2. React renders unsanitized HTML\n'
                                            '3. JavaScript executes in victim browser\n\n'
                                            '**Remediation**: Use textContent or sanitize with DOMPurify.'
                                        ),
                                        severity=Severity.CRITICAL,
                                        source_url=file_path,
                                        location=Location(file_path, line, line, value_text[:200]),
                                        metadata={
                                            'framework': 'React',
                                            'vulnerability_class': 'dangerouslySetInnerHTML XSS',
                                            'cwe': 'CWE-79',
                                            'owasp': 'A03:2021 - Injection',
                                            'user_source': source_pattern,
                                            'remediation': 'Use DOMPurify.sanitize() or avoid dangerouslySetInnerHTML'
                                        }
                                    ))
                                    break
        
        return findings
    
    def _detect_useeffect_bugs(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect useEffect dependency bugs leading to stale closures with security state.
        
        Pattern: useEffect accesses security vars but missing from deps array
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee_name = self.parser.get_callee_name(node)
                
                if callee_name and callee_name == 'useEffect':
                    args = self.parser.get_call_arguments(node)
                    if len(args) >= 1:
                        # Extract callback function
                        callback_node = args[0]
                        callback_text = self.parser.get_node_text(callback_node)
                        
                        # Extract dependencies array
                        deps_text = ''
                        if len(args) >= 2:
                            deps_node = args[1]
                            deps_text = self.parser.get_node_text(deps_node)
                        
                        # Check for security-sensitive variables in callback
                        security_vars = [
                            'isAdmin', 'isAuthenticated', 'role', 'permissions',
                            'token', 'userId', 'sessionId', 'apiKey'
                        ]
                        
                        missing_deps = []
                        for var in security_vars:
                            if re.search(rf'\b{var}\b', callback_text) and var not in deps_text:
                                missing_deps.append(var)
                        
                        if missing_deps:
                            line = node.start_point[0] + 1
                            
                            findings.append(Finding(
                                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                                title='React useEffect Stale Closure with Security State',
                                description=(
                                    f'useEffect accesses security variables but missing from dependencies.\n\n'
                                    f'**Missing dependencies**: {", ".join(missing_deps)}\n'
                                    f'**Risk**: Stale closure may use old auth state, allowing bypass.\n\n'
                                    f'**Attack Scenario**:\n'
                                    f'1. User logs in → isAuthenticated=true, useEffect runs\n'
                                    f'2. User logs out → isAuthenticated=false\n'
                                    f'3. useEffect callback still has old isAuthenticated=true\n'
                                    f'4. Authorization check bypassed due to stale closure\n\n'
                                    f'**Remediation**: Add {missing_deps} to dependency array.'
                                ),
                                severity=Severity.MEDIUM,
                                source_url=file_path,
                                location=Location(file_path, line, line, callback_text[:200]),
                                metadata={
                                    'framework': 'React',
                                    'vulnerability_class': 'useEffect Stale Closure',
                                    'cwe': 'CWE-362',
                                    'owasp': 'A04:2021 - Insecure Design',
                                    'missing_dependencies': missing_deps,
                                    'current_deps': deps_text
                                }
                            ))
        
        return findings
    
    def _detect_props_security_state(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect security state passed via props without validation.
        
        Pattern: <ProtectedComponent isAdmin={true} /> hardcoded or from URL
        """
        findings = []
        
        # Find JSX elements with security props
        for node in self.parser.walk(ast):
            if node.type in ('JSXOpeningElement', 'jsx_opening_element'):
                # Get component name
                name_node = node.child_by_field_name('name')
                if name_node:
                    component_name = self.parser.get_node_text(name_node)
                    
                    # Look for security-sensitive attributes
                    for attr_node in node.children:
                        if attr_node.type in ('JSXAttribute', 'jsx_attribute'):
                            attr_name_node = attr_node.child_by_field_name('name')
                            attr_value_node = attr_node.child_by_field_name('value')
                            
                            if attr_name_node and attr_value_node:
                                attr_name = self.parser.get_node_text(attr_name_node)
                                attr_value = self.parser.get_node_text(attr_value_node)
                                
                                # Check for security props with suspicious values
                                security_props = ['isAdmin', 'role', 'permissions', 'canEdit', 'canDelete', 'isAuthenticated']
                                
                                if attr_name in security_props:
                                    # Hardcoded true or from URL
                                    suspicious_patterns = [
                                        r'{true}',
                                        r'location\.',
                                        r'URLSearchParams',
                                        r'window\.name'
                                    ]
                                    
                                    for pattern in suspicious_patterns:
                                        if re.search(pattern, attr_value):
                                            line = attr_node.start_point[0] + 1
                                            
                                            findings.append(Finding(
                                                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                                                title='React Props Security State Without Validation',
                                                description=(
                                                    f'Security prop `{attr_name}` passed without server validation.\n\n'
                                                    f'**Component**: <{component_name} {attr_name}={{...}} />\n'
                                                    f'**Risk**: Client-controlled authorization state.\n\n'
                                                    f'**Attack Scenario**:\n'
                                                    f'1. Component trusts `{attr_name}` prop for access control\n'
                                                    f'2. Attacker modifies React tree via DevTools\n'
                                                    f'3. Or passes URL parameter: ?{attr_name}=true\n'
                                                    f'4. Bypasses client-side authorization\n\n'
                                                    f'**Remediation**: Verify permissions server-side, not via props.'
                                                ),
                                                severity=Severity.HIGH,
                                                source_url=file_path,
                                                location=Location(file_path, line, line, f'<{component_name} {attr_name}={attr_value} />'),
                                                metadata={
                                                    'framework': 'React',
                                                    'vulnerability_class': 'Props Security State',
                                                    'cwe': 'CWE-807',
                                                    'owasp': 'A01:2021 - Broken Access Control',
                                                    'component': component_name,
                                                    'security_prop': attr_name
                                                }
                                            ))
                                            break
        
        return findings
    
    def _detect_react_router_bypass(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect React Router auth bypass patterns.
        
        Pattern: <PrivateRoute> without server-side validation
        """
        findings = []
        
        # Find PrivateRoute or protected route components
        for node in self.parser.walk(ast):
            # Look for component definitions that implement routing guards
            if node.type in ('VariableDeclarator', 'variable_declarator', 'FunctionDeclaration', 'function_declaration'):
                node_text = self.parser.get_node_text(node)
                
                # Check if it's a route guard component
                route_guard_patterns = [
                    r'PrivateRoute',
                    r'ProtectedRoute',
                    r'AuthRoute',
                    r'RequireAuth'
                ]
                
                is_route_guard = any(re.search(pattern, node_text) for pattern in route_guard_patterns)
                
                if is_route_guard:
                    # Check if it only uses client-side state
                    client_auth_patterns = [
                        r'localStorage\.getItem',
                        r'sessionStorage\.getItem',
                        r'isAuthenticated',
                        r'isLoggedIn'
                    ]
                    
                    server_validation_patterns = [
                        r'fetch\(',
                        r'axios\.',
                        r'api\.',
                        r'verifyToken',
                        r'validateSession'
                    ]
                    
                    has_client_auth = any(re.search(pattern, node_text) for pattern in client_auth_patterns)
                    has_server_validation = any(re.search(pattern, node_text) for pattern in server_validation_patterns)
                    
                    if has_client_auth and not has_server_validation:
                        line = node.start_point[0] + 1
                        
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                            title='React Router Auth Bypass - Client-Only Check',
                            description=(
                                'Route guard only checks client-side authentication state.\n\n'
                                '**Risk**: Authentication can be bypassed via localStorage manipulation.\n'
                                '**Pattern**: Uses localStorage/sessionStorage but no server validation.\n\n'
                                '**Attack Scenario**:\n'
                                '1. Open browser DevTools console\n'
                                '2. Execute: `localStorage.setItem("token", "fake-token")`\n'
                                '3. Or: `localStorage.setItem("isAuthenticated", "true")`\n'
                                '4. PrivateRoute checks localStorage → allows access\n'
                                '5. Bypass authentication without valid credentials\n\n'
                                '**Remediation**: Always verify token/session server-side in route guard.'
                            ),
                            severity=Severity.CRITICAL,
                            source_url=file_path,
                            location=Location(file_path, line, line, node_text[:300]),
                            metadata={
                                'framework': 'React',
                                'vulnerability_class': 'React Router Auth Bypass',
                                'cwe': 'CWE-287',
                                'owasp': 'A07:2021 - Identification and Authentication Failures',
                                'router_component': 'PrivateRoute/ProtectedRoute',
                                'client_auth_detected': True,
                                'server_validation_detected': False
                            }
                        ))
        
        return findings
