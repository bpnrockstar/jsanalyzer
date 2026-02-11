"""
Framework Knowledge Base - Deep understanding of React/Vue/Angular/Svelte

Provides framework-specific security knowledge:
- Framework-specific vulnerabilities
- Security best practices per framework
- Auto-protection mechanisms
- Common pitfalls and bypasses
"""

from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass
from enum import Enum


class FrameworkType(Enum):
    """Supported frameworks"""
    REACT = "react"
    VUE = "vue"
    ANGULAR = "angular"
    SVELTE = "svelte"
    NEXT_JS = "nextjs"
    NUXT = "nuxt"
    UNKNOWN = "unknown"


class FrameworkVersion(Enum):
    """Framework version ranges for vulnerability context"""
    REACT_16 = "react_16"
    REACT_17 = "react_17"
    REACT_18 = "react_18"
    VUE_2 = "vue_2"
    VUE_3 = "vue_3"
    ANGULAR_12_PLUS = "angular_12+"
    SVELTE_3 = "svelte_3"


@dataclass
class FrameworkVulnerability:
    """Framework-specific vulnerability pattern"""
    name: str
    framework: FrameworkType
    description: str
    dangerous_patterns: List[str]
    safe_patterns: List[str]
    severity: str
    affected_versions: List[str]
    mitigation: str
    example_vulnerable: str
    example_safe: str


@dataclass
class FrameworkProtection:
    """Built-in framework security protection"""
    name: str
    what_it_protects: str
    how_it_works: str
    can_be_bypassed: bool
    bypass_conditions: List[str]
    limitations: List[str]


class FrameworkKnowledgeBase:
    """Deep framework-specific security knowledge"""
    
    def __init__(self):
        self.framework_vulnerabilities = self._build_vulnerability_db()
        self.framework_protections = self._build_protection_db()
        self.framework_patterns = self._build_pattern_db()
        self.hooks_knowledge = self._build_hooks_knowledge()
        self.reactivity_knowledge = self._build_reactivity_knowledge()
    
    def detect_framework(self, code: str, imports: List[str]) -> FrameworkType:
        """Detect which framework is being used"""
        code_lower = code.lower()
        imports_str = ' '.join(imports).lower()
        
        # React detection
        if any(pattern in imports_str for pattern in ['react', 'react-dom', 'next']):
            if 'next' in imports_str:
                return FrameworkType.NEXT_JS
            return FrameworkType.REACT
        
        # Vue detection
        if any(pattern in imports_str for pattern in ['vue', 'nuxt']):
            if 'nuxt' in imports_str:
                return FrameworkType.NUXT
            return FrameworkType.VUE
        
        # Angular detection
        if '@angular' in imports_str or 'angular' in imports_str:
            return FrameworkType.ANGULAR
        
        # Svelte detection
        if 'svelte' in imports_str:
            return FrameworkType.SVELTE
        
        # Heuristic detection from code patterns
        if any(pattern in code for pattern in ['useState', 'useEffect', 'jsx']):
            return FrameworkType.REACT
        
        if any(pattern in code for pattern in ['v-model', 'v-bind', 'v-if']):
            return FrameworkType.VUE
        
        if '$:' in code or '$' in code and 'svelte' in code_lower:
            return FrameworkType.SVELTE
        
        return FrameworkType.UNKNOWN
    
    def get_framework_vulnerabilities(
        self,
        framework: FrameworkType,
        code: str
    ) -> List[FrameworkVulnerability]:
        """Get framework-specific vulnerabilities in code"""
        vulns = []
        
        framework_vulns = [
            v for v in self.framework_vulnerabilities
            if v.framework == framework
        ]
        
        for vuln in framework_vulns:
            for pattern in vuln.dangerous_patterns:
                if pattern in code:
                    # Check if safe pattern is also present
                    has_mitigation = any(safe in code for safe in vuln.safe_patterns)
                    if not has_mitigation:
                        vulns.append(vuln)
                        break
        
        return vulns
    
    def get_framework_protection(
        self,
        framework: FrameworkType,
        protection_name: str
    ) -> Optional[FrameworkProtection]:
        """Get details about framework's built-in protection"""
        key = f"{framework.value}_{protection_name}"
        return self.framework_protections.get(key)
    
    def is_protection_bypassed(
        self,
        framework: FrameworkType,
        protection_name: str,
        code: str
    ) -> bool:
        """Check if framework protection is bypassed"""
        protection = self.get_framework_protection(framework, protection_name)
        if not protection or not protection.can_be_bypassed:
            return False
        
        # Check bypass conditions
        for bypass_condition in protection.bypass_conditions:
            if bypass_condition in code:
                return True
        
        return False
    
    def analyze_react_hooks(self, code: str) -> Dict[str, Any]:
        """Analyze React hooks for security issues"""
        issues = []
        
        # useEffect with missing dependencies
        if 'useEffect' in code:
            if 'eslint-disable' in code and 'exhaustive-deps' in code:
                issues.append({
                    'type': 'disabled_dependency_check',
                    'severity': 'medium',
                    'description': 'Disabled exhaustive-deps rule can hide dependency bugs',
                    'line': 'useEffect with disabled exhaustive-deps'
                })
        
        # useState with user input
        if 'useState' in code and any(src in code for src in ['location.', 'window.', 'document.']):
            issues.append({
                'type': 'user_controlled_state',
                'severity': 'high',
                'description': 'User-controlled input in useState can lead to state pollution',
                'mitigation': 'Validate and sanitize input before setting state'
            })
        
        # useMemo/useCallback with sensitive operations
        if any(hook in code for hook in ['useMemo', 'useCallback']):
            if any(sensitive in code for sensitive in ['password', 'token', 'secret', 'key']):
                issues.append({
                    'type': 'sensitive_memoization',
                    'severity': 'low',
                    'description': 'Memoizing sensitive data might leak it in React DevTools',
                    'mitigation': 'Avoid memoizing passwords, tokens, or secrets'
                })
        
        # dangerouslySetInnerHTML (obvious XSS risk)
        if 'dangerouslySetInnerHTML' in code:
            issues.append({
                'type': 'dangerous_html',
                'severity': 'critical',
                'description': 'dangerouslySetInnerHTML bypasses React XSS protection',
                'mitigation': 'Use DOMPurify.sanitize() or avoid dangerouslySetInnerHTML'
            })
        
        return {
            'framework': 'React',
            'hooks_found': self._extract_hooks(code),
            'issues': issues,
            'has_security_issues': len(issues) > 0
        }
    
    def analyze_vue_reactivity(self, code: str) -> Dict[str, Any]:
        """Analyze Vue reactivity for security issues"""
        issues = []
        
        # v-html directive (XSS risk)
        if 'v-html' in code:
            issues.append({
                'type': 'vue_html_injection',
                'severity': 'critical',
                'description': 'v-html can inject untrusted HTML (XSS)',
                'mitigation': 'Use v-text or {{ }} interpolation instead'
            })
        
        # Unescaped v-bind:href
        if 'v-bind:href' in code or ':href' in code:
            if 'javascript:' in code.lower() or 'data:' in code.lower():
                issues.append({
                    'type': 'javascript_url',
                    'severity': 'high',
                    'description': 'javascript: URLs in v-bind:href can execute code',
                    'mitigation': 'Sanitize URLs and block javascript: protocol'
                })
        
        # ref() with user input
        if 'ref(' in code and any(src in code for src in ['$route.', '$router.', 'window.']):
            issues.append({
                'type': 'user_controlled_ref',
                'severity': 'medium',
                'description': 'User-controlled input in ref() can pollute reactive state',
                'mitigation': 'Validate user input before creating reactive references'
            })
        
        # watch() with side effects on user data
        if 'watch(' in code or 'watchEffect(' in code:
            if any(sink in code for sink in ['eval(', 'Function(', 'innerHTML']):
                issues.append({
                    'type': 'dangerous_watcher',
                    'severity': 'high',
                    'description': 'Watcher with dangerous side effects',
                    'mitigation': 'Avoid eval/Function/innerHTML in watchers'
                })
        
        return {
            'framework': 'Vue',
            'directives_found': self._extract_vue_directives(code),
            'issues': issues,
            'has_security_issues': len(issues) > 0
        }
    
    def analyze_angular_patterns(self, code: str) -> Dict[str, Any]:
        """Analyze Angular-specific security patterns"""
        issues = []
        
        # bypassSecurityTrust* methods
        bypass_methods = [
            'bypassSecurityTrustHtml',
            'bypassSecurityTrustScript',
            'bypassSecurityTrustStyle',
            'bypassSecurityTrustUrl',
            'bypassSecurityTrustResourceUrl'
        ]
        
        for method in bypass_methods:
            if method in code:
                issues.append({
                    'type': 'security_bypass',
                    'severity': 'critical',
                    'description': f'{method} bypasses Angular sanitization',
                    'mitigation': 'Only use with trusted, validated content',
                    'method': method
                })
        
        # innerHTML in Angular templates
        if '[innerHTML]' in code:
            issues.append({
                'type': 'angular_html_binding',
                'severity': 'high',
                'description': '[innerHTML] can inject HTML (Angular sanitizes by default)',
                'mitigation': 'Ensure content is trusted or use text interpolation'
            })
        
        # HTTP requests without CSRF protection
        if 'HttpClient' in code and 'post' in code:
            if 'HttpXsrfTokenExtractor' not in code:
                issues.append({
                    'type': 'missing_csrf_protection',
                    'severity': 'medium',
                    'description': 'POST request without explicit CSRF token',
                    'mitigation': 'Verify CSRF protection is enabled globally'
                })
        
        return {
            'framework': 'Angular',
            'issues': issues,
            'has_security_issues': len(issues) > 0
        }
    
    def get_framework_specific_advice(
        self,
        framework: FrameworkType,
        vulnerability_type: str
    ) -> str:
        """Get framework-specific security advice"""
        advice_db = {
            (FrameworkType.REACT, 'xss'): (
                "React automatically escapes JSX content, but:\n"
                "1. DON'T use dangerouslySetInnerHTML without DOMPurify\n"
                "2. DON'T render user input as JSX (createElement with user data)\n"
                "3. DO use {} interpolation for text content\n"
                "4. DO sanitize if you must use dangerouslySetInnerHTML"
            ),
            (FrameworkType.VUE, 'xss'): (
                "Vue escapes {{ }} interpolation, but:\n"
                "1. DON'T use v-html with user input\n"
                "2. DO use {{ }} or v-text for user content\n"
                "3. DO sanitize URLs in v-bind:href\n"
                "4. AVOID javascript: URLs entirely"
            ),
            (FrameworkType.ANGULAR, 'xss'): (
                "Angular sanitizes by default, but:\n"
                "1. DON'T use bypassSecurityTrust* unless absolutely necessary\n"
                "2. DO rely on Angular's automatic sanitization\n"
                "3. DO validate even with sanitization\n"
                "4. AVOID [innerHTML] when possible"
            ),
            (FrameworkType.REACT, 'state_pollution'): (
                "React state security:\n"
                "1. Validate user input before useState/useReducer\n"
                "2. Don't spread user objects into state (...userInput)\n"
                "3. Use allowlists for accepted properties\n"
                "4. Be careful with URL parameters → state"
            ),
        }
        
        key = (framework, vulnerability_type)
        return advice_db.get(key, "No framework-specific advice available")
    
    def _build_vulnerability_db(self) -> List[FrameworkVulnerability]:
        """Build database of framework-specific vulnerabilities"""
        return [
            FrameworkVulnerability(
                name="React dangerouslySetInnerHTML XSS",
                framework=FrameworkType.REACT,
                description="Bypasses React's built-in XSS protection",
                dangerous_patterns=['dangerouslySetInnerHTML'],
                safe_patterns=['DOMPurify.sanitize', 'sanitize('],
                severity="critical",
                affected_versions=["all"],
                mitigation="Use DOMPurify.sanitize() or avoid dangerouslySetInnerHTML",
                example_vulnerable="<div dangerouslySetInnerHTML={{__html: userInput}} />",
                example_safe="<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(userInput)}} />"
            ),
            FrameworkVulnerability(
                name="Vue v-html XSS",
                framework=FrameworkType.VUE,
                description="v-html renders raw HTML without escaping",
                dangerous_patterns=['v-html'],
                safe_patterns=['v-text', '{{'],
                severity="critical",
                affected_versions=["all"],
                mitigation="Use v-text or {{ }} interpolation",
                example_vulnerable='<div v-html="userInput"></div>',
                example_safe='<div>{{ userInput }}</div>'
            ),
            FrameworkVulnerability(
                name="Angular Security Bypass",
                framework=FrameworkType.ANGULAR,
                description="Bypasses Angular's automatic sanitization",
                dangerous_patterns=['bypassSecurityTrust'],
                safe_patterns=['DomSanitizer.sanitize'],
                severity="critical",
                affected_versions=["all"],
                mitigation="Only use with validated, trusted content",
                example_vulnerable="this.sanitizer.bypassSecurityTrustHtml(userInput)",
                example_safe="// Don't bypass - let Angular sanitize"
            ),
            FrameworkVulnerability(
                name="Next.js getServerSideProps SSRF",
                framework=FrameworkType.NEXT_JS,
                description="Server-side fetch with user input can cause SSRF",
                dangerous_patterns=['getServerSideProps', 'fetch('],
                safe_patterns=['allowlist', 'URL validation'],
                severity="high",
                affected_versions=["all"],
                mitigation="Validate URLs against allowlist",
                example_vulnerable="const res = await fetch(params.url);",
                example_safe="if (ALLOWED_URLS.includes(url)) { await fetch(url); }"
            ),
        ]
    
    def _build_protection_db(self) -> Dict[str, FrameworkProtection]:
        """Build database of framework protections"""
        return {
            'react_jsx_escaping': FrameworkProtection(
                name="React JSX Auto-Escaping",
                what_it_protects="XSS via JSX interpolation",
                how_it_works="React escapes all values in {} by default",
                can_be_bypassed=True,
                bypass_conditions=['dangerouslySetInnerHTML', 'React.createElement with untrusted'],
                limitations=['Only protects JSX interpolation', 'Not DOM manipulation']
            ),
            'vue_template_escaping': FrameworkProtection(
                name="Vue Template Escaping",
                what_it_protects="XSS via template interpolation",
                how_it_works="Vue escapes {{ }} interpolation",
                can_be_bypassed=True,
                bypass_conditions=['v-html', 'v-bind:href with javascript:'],
                limitations=['v-html bypasses it', 'URL sanitization limited']
            ),
            'angular_sanitization': FrameworkProtection(
                name="Angular Automatic Sanitization",
                what_it_protects="XSS, script injection, unsafe URLs",
                how_it_works="DomSanitizer automatically cleans content",
                can_be_bypassed=True,
                bypass_conditions=['bypassSecurityTrust*'],
                limitations=['Can be explicitly bypassed', 'Complex HTML may slip through']
            ),
        }
    
    def _build_pattern_db(self) -> Dict[str, List[str]]:
        """Build pattern database for each framework"""
        return {
            'react_dangerous': [
                'dangerouslySetInnerHTML',
                'createElement(userInput',
                'eval(',
                'Function(',
                '__html:',
            ],
            'vue_dangerous': [
                'v-html',
                ':href="javascript:',
                'v-bind:href="data:',
                '$el.innerHTML',
            ],
            'angular_dangerous': [
                'bypassSecurityTrustHtml',
                'bypassSecurityTrustScript',
                'bypassSecurityTrustUrl',
                '[innerHTML]',
            ],
        }
    
    def _build_hooks_knowledge(self) -> Dict[str, Dict]:
        """Build React hooks security knowledge"""
        return {
            'useState': {
                'risks': ['State pollution from user input', 'Type confusion'],
                'safe_usage': 'Validate and type-check before setting state',
                'dangerous_with': ['location.', 'window.', 'URL parameters']
            },
            'useEffect': {
                'risks': ['Missing dependencies can hide bugs', 'Race conditions'],
                'safe_usage': 'Always include all dependencies',
                'dangerous_with': ['async/await without cleanup', 'DOM manipulation']
            },
            'useRef': {
                'risks': ['Direct DOM manipulation bypasses React', 'XSS via .current.innerHTML'],
                'safe_usage': 'Avoid direct innerHTML/outerHTML manipulation',
                'dangerous_with': ['innerHTML', 'outerHTML', 'insertAdjacentHTML']
            },
            'useMemo': {
                'risks': ['Memoized sensitive data visible in DevTools'],
                'safe_usage': 'Don\'t memoize passwords/tokens/secrets',
                'dangerous_with': ['password', 'token', 'secret', 'apiKey']
            },
        }
    
    def _build_reactivity_knowledge(self) -> Dict[str, Dict]:
        """Build Vue reactivity security knowledge"""
        return {
            'ref': {
                'risks': ['Reactive state pollution', 'Unintended reactivity'],
                'safe_usage': 'Validate user input before creating refs',
                'dangerous_with': ['$route.params', '$route.query', 'window.location']
            },
            'reactive': {
                'risks': ['Deep reactivity can expose sensitive data', 'Prototype pollution'],
                'safe_usage': 'Don\'t spread user objects into reactive()',
                'dangerous_with': ['...userInput', 'Object.assign(reactive(), user)']
            },
            'watch': {
                'risks': ['Watchers can create infinite loops', 'Side effects on user data'],
                'safe_usage': 'Avoid dangerous operations in watchers',
                'dangerous_with': ['eval', 'Function', 'innerHTML']
            },
        }
    
    def _extract_hooks(self, code: str) -> List[str]:
        """Extract React hooks used in code"""
        hooks = ['useState', 'useEffect', 'useContext', 'useReducer', 'useCallback', 
                 'useMemo', 'useRef', 'useImperativeHandle', 'useLayoutEffect', 'useDebugValue']
        return [hook for hook in hooks if hook in code]
    
    def _extract_vue_directives(self, code: str) -> List[str]:
        """Extract Vue directives used in code"""
        directives = ['v-if', 'v-for', 'v-model', 'v-bind', 'v-on', 'v-html', 
                      'v-text', 'v-show', 'v-once', 'v-pre', 'v-cloak']
        return [directive for directive in directives if directive in code]
