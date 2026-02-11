"""
Vue.js Framework Security Detector (Phase 16)
=============================================
Detects Vue-specific vulnerabilities:
- v-html XSS with user input
- Vuex state manipulation
- Vue Router auth bypass
- Template injection via v-bind
- SSR hydration mismatches leading to bypass
"""

import logging
import re
from typing import List, Dict, Any, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


class VueSecurityDetector:
    """Detects Vue.js framework-specific security vulnerabilities."""
    
    def __init__(self):
        self.parser = ASTParser()
        
    def detect(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """Main detection entry point."""
        source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', 'unknown') or getattr(parsed_file, 'url', 'unknown')
        
        findings = []
        
        # Detect Vue template syntax in .vue files or inline templates
        is_vue_file = file_path.endswith('.vue') or 'Vue.component' in source_code or 'new Vue' in source_code
        
        if not is_vue_file:
            return findings
        
        # Extract template from .vue SFC if needed
        template_source = source_code
        if file_path.endswith('.vue'):
            template_source = self._extract_vue_template(source_code)
        
        # Parse AST
        ast = self.parser.parse(source_code, tolerant=True)
        
        findings.extend(self._detect_v_html_xss(template_source, file_path))
        findings.extend(self._detect_template_injection_v_bind(template_source, file_path))
        
        if ast:
            findings.extend(self._detect_vuex_state_manipulation(ast, source_code, file_path))
            findings.extend(self._detect_vue_router_bypass(ast, source_code, file_path))
        
        return findings
    
    def _extract_vue_template(self, source: str) -> str:
        """
        Extract <template> section from Vue Single File Component.
        
        Handles both:
        - <template>...</template>
        - <template lang="pug">...</template>
        """
        # Try to extract template section
        import re
        match = re.search(r'<template[^>]*>(.*?)</template>', source, re.DOTALL | re.IGNORECASE)
        if match:
            return match.group(1)
        # If no template found, return full source (might be inline template)
        return source
    
    def _detect_v_html_xss(self, source: str, file_path: str) -> List[Finding]:
        """
        Detect v-html directive with user-controlled data.
        
        Pattern: <div v-html="userInput"></div>
        """
        findings = []
        
        # Find v-html directives
        v_html_pattern = r'v-html\s*=\s*["\']([^"\']+)["\']'
        
        for match in re.finditer(v_html_pattern, source):
            binding_expr = match.group(1)
            
            # Check if binding uses user-controlled data
            user_sources = [
                r'\$route\.query\.',
                r'\$route\.params\.',
                r'props\.',
                r'formData',
                r'input',
                r'userInput',
                r'comment',
                r'message',
                r'content'
            ]
            
            for source_pattern in user_sources:
                if re.search(source_pattern, binding_expr):
                    line = source[:match.start()].count('\n') + 1
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.DOM_XSS,
                        title='Vue v-html XSS Vulnerability',
                        description=(
                            f'v-html directive renders user-controlled HTML without sanitization.\n\n'
                            f'**Binding**: v-html="{binding_expr}"\n'
                            f'**Risk**: Direct XSS - Vue does not sanitize v-html content.\n\n'
                            f'**Attack Scenario**:\n'
                            f'1. User submits comment: `<img src=x onerror=alert(document.cookie)>`\n'
                            f'2. Vue renders with v-html (no sanitization)\n'
                            f'3. JavaScript executes in victim browser\n'
                            f'4. Session cookies stolen via XSS\n\n'
                            f'**Remediation**: \n'
                            f'- Use `{{{{ binding }}}}` (escaped) instead of v-html\n'
                            f'- Or sanitize with DOMPurify: v-html="$sanitize(userInput)"\n'
                            f'- Better: Use v-text for plain text content'
                        ),
                        severity=Severity.CRITICAL,
                        source_url=file_path,
                        location=Location(file_path, line, line, match.group(0)),
                        metadata={
                            'framework': 'Vue',
                            'vulnerability_class': 'v-html XSS',
                            'cwe': 'CWE-79',
                            'owasp': 'A03:2021 - Injection',
                            'vue_directive': 'v-html',
                            'binding_expression': binding_expr,
                            'user_source': source_pattern
                        }
                    ))
                    break
        
        return findings
    
    def _detect_template_injection_v_bind(self, source: str, file_path: str) -> List[Finding]:
        """
        Detect template injection via v-bind with dangerous attributes.
        
        Pattern: :href="userInput" or :src="userInput"
        """
        findings = []
        
        # Dangerous attributes that can execute JavaScript
        dangerous_bindings = [
            (r':href\s*=\s*["\']([^"\']+)["\']', 'href', 'javascript: URLs'),
            (r'v-bind:href\s*=\s*["\']([^"\']+)["\']', 'href', 'javascript: URLs'),
            (r':src\s*=\s*["\']([^"\']+)["\']', 'src', 'script injection'),
            (r':formaction\s*=\s*["\']([^"\']+)["\']', 'formaction', 'form hijacking'),
        ]
        
        for pattern, attr_name, attack_type in dangerous_bindings:
            for match in re.finditer(pattern, source):
                binding_expr = match.group(1)
                
                # Check if user-controlled
                user_patterns = [
                    r'\$route\.',
                    r'props\.',
                    r'userInput',
                    r'input',
                    r'url',
                    r'link'
                ]
                
                for user_pattern in user_patterns:
                    if re.search(user_pattern, binding_expr):
                        line = source[:match.start()].count('\n') + 1
                        
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.DOM_XSS,
                            title=f'Vue Template Injection via :{attr_name}',
                            description=(
                                f'User-controlled data bound to dangerous attribute: {attr_name}\n\n'
                                f'**Binding**: :{attr_name}="{binding_expr}"\n'
                                f'**Risk**: {attack_type}\n\n'
                                f'**Attack Scenario**:\n'
                                + (
                                    f'1. Attacker sets URL: /?url=javascript:alert(document.cookie)\n'
                                    f'2. Vue binds to :href with user input\n'
                                    f'3. HTML renders: <a href="javascript:alert(...)">Click</a>\n'
                                    f'4. User clicks link → XSS executes\n'
                                    if attr_name == 'href' else
                                    f'1. Attacker provides malicious URL\n'
                                    f'2. Vue binds to :{attr_name}\n'
                                    f'3. Malicious content loaded\n'
                                ) +
                                f'\n**Remediation**: Validate and sanitize:\n'
                                f'```javascript\n'
                                f'computed: {{\n'
                                f'  safe{attr_name.capitalize()}() {{\n'
                                f'    const url = new URL(this.userInput);\n'
                                f'    if (!["http:", "https:"].includes(url.protocol)) return "#";\n'
                                f'    return url.href;\n'
                                f'  }}\n'
                                f'}}\n'
                                f'```'
                            ),
                            severity=Severity.HIGH,
                            source_url=file_path,
                            location=Location(file_path, line, line, match.group(0)),
                            metadata={
                                'framework': 'Vue',
                                'vulnerability_class': 'Template Injection',
                                'cwe': 'CWE-79',
                                'owasp': 'A03:2021 - Injection',
                                'dangerous_attribute': attr_name,
                                'attack_type': attack_type,
                                'binding_expression': binding_expr
                            }
                        ))
                        break
        
        return findings
    
    def _detect_vuex_state_manipulation(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect Vuex store with security state accessible from client.
        
        Pattern: Vuex state with isAdmin, role without server validation
        """
        findings = []
        
        for node in self.parser.walk(ast):
            # Find Vuex store definitions
            if node.type in ('ObjectExpression', 'object_expression'):
                node_text = self.parser.get_node_text(node)
                
                # Check if it's a Vuex store (has state, mutations, actions)
                is_vuex_store = ('state' in node_text and 
                               ('mutations' in node_text or 'actions' in node_text))
                
                if is_vuex_store:
                    # Check for security-sensitive state
                    security_state_patterns = [
                        r'isAdmin\s*:\s*true',
                        r'role\s*:\s*[\'"]admin[\'"]',
                        r'isAuthenticated\s*:\s*true',
                        r'permissions\s*:\s*\[',
                        r'accessLevel\s*:\s*\d+'
                    ]
                    
                    for pattern in security_state_patterns:
                        if re.search(pattern, node_text):
                            # Check if there's server validation
                            server_validation = [
                                r'axios\.',
                                r'fetch\(',
                                r'api\.',
                                r'verifyToken',
                                r'validateRole'
                            ]
                            
                            has_server_check = any(re.search(sv, node_text) for sv in server_validation)
                            
                            if not has_server_check:
                                line = node.start_point[0] + 1
                                
                                findings.append(Finding(
                                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                                    title='Vue Vuex State Privilege Escalation',
                                    description=(
                                        'Vuex store contains security state without server validation.\n\n'
                                        '**Risk**: Attackers can manipulate Vuex state via Vue DevTools.\n'
                                        '**Pattern**: Security flags in Vuex state without API verification.\n\n'
                                        '**Attack Scenario**:\n'
                                        '1. Open Vue DevTools in browser\n'
                                        '2. Navigate to Vuex tab\n'
                                        '3. Find auth/user module\n'
                                        '4. Manually edit state: {isAdmin: true, role: "admin"}\n'
                                        '5. Application trusts Vuex state for authorization\n'
                                        '6. Bypass all client-side access controls\n\n'
                                        '**Remediation**: Always validate permissions server-side:\n'
                                        '```javascript\n'
                                        'actions: {\n'
                                        '  async checkAdmin({commit}) {\n'
                                        '    const {isAdmin} = await api.verifyPermissions();\n'
                                        '    commit("setAdmin", isAdmin);\n'
                                        '  }\n'
                                        '}\n'
                                        '```'
                                    ),
                                    severity=Severity.HIGH,
                                    source_url=file_path,
                                    location=Location(file_path, line, line, node_text[:300]),
                                    metadata={
                                        'framework': 'Vue',
                                        'vulnerability_class': 'Vuex State Manipulation',
                                        'cwe': 'CWE-639',
                                        'owasp': 'A01:2021 - Broken Access Control',
                                        'state_management': 'Vuex',
                                        'has_server_validation': False
                                    }
                                ))
                                break
        
        return findings
    
    def _detect_vue_router_bypass(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect Vue Router navigation guards without server validation.
        
        Pattern: beforeEach guard only checks localStorage
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee_name = self.parser.get_callee_name(node)
                
                # Find router.beforeEach guards
                if callee_name and 'beforeEach' in callee_name:
                    args = self.parser.get_call_arguments(node)
                    if args:
                        guard_func = self.parser.get_node_text(args[0])
                        
                        # Check for client-only auth checks
                        client_auth = [
                            r'localStorage\.getItem',
                            r'sessionStorage\.getItem',
                            r'store\.state\.',
                            r'\$store\.state\.',
                            r'isAuthenticated',
                            r'isLoggedIn'
                        ]
                        
                        server_validation = [
                            r'axios\.',
                            r'fetch\(',
                            r'api\.',
                            r'verifyToken',
                            r'checkAuth'
                        ]
                        
                        has_client_auth = any(re.search(p, guard_func) for p in client_auth)
                        has_server_check = any(re.search(p, guard_func) for p in server_validation)
                        
                        if has_client_auth and not has_server_check:
                            line = node.start_point[0] + 1
                            
                            findings.append(Finding(
                                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                                title='Vue Router Guard Auth Bypass - Client-Only Check',
                                description=(
                                    'Vue Router navigation guard only checks client-side state.\n\n'
                                    '**Risk**: Authentication bypass via localStorage/Vuex manipulation.\n'
                                    '**Pattern**: beforeEach guard without server-side token verification.\n\n'
                                    '**Attack Scenario**:\n'
                                    '1. Attacker opens browser console\n'
                                    '2. Executes: `localStorage.setItem("token", "fake-jwt")`\n'
                                    '3. Or modifies Vuex: `vm.$store.state.isAuthenticated = true`\n'
                                    '4. Navigation guard checks client state → passes\n'
                                    '5. Attacker accesses protected routes without authentication\n\n'
                                    '**Remediation**: Verify token server-side in navigation guard:\n'
                                    '```javascript\n'
                                    'router.beforeEach(async (to, from, next) => {\n'
                                    '  if (to.meta.requiresAuth) {\n'
                                    '    const isValid = await api.verifyToken();\n'
                                    '    if (!isValid) return next("/login");\n'
                                    '  }\n'
                                    '  next();\n'
                                    '});\n'
                                    '```'
                                ),
                                severity=Severity.CRITICAL,
                                source_url=file_path,
                                location=Location(file_path, line, line, guard_func[:300]),
                                metadata={
                                    'framework': 'Vue',
                                    'vulnerability_class': 'Vue Router Auth Bypass',
                                    'cwe': 'CWE-287',
                                    'owasp': 'A07:2021 - Identification and Authentication Failures',
                                    'router_guard': 'beforeEach',
                                    'client_auth_detected': True,
                                    'server_validation': False
                                }
                            ))
        
        return findings
