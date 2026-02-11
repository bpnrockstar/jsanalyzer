"""
Next.js Framework Security Detector (Phase 16)
==============================================
Detects Next.js-specific vulnerabilities:
- getServerSideProps data leakage
- getStaticProps secrets in client bundle
- API routes without authentication
- Server-side SSRF via fetch in SSR
- Client-side navigation with sensitive data in URL
"""

import logging
import re
from typing import List, Dict, Any, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


class NextJSSecurityDetector:
    """Detects Next.js framework-specific security vulnerabilities."""
    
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
            findings.extend(self._detect_gssp_data_leakage(ast, source_code, file_path))
            findings.extend(self._detect_gsp_secrets_leakage(ast, source_code, file_path))
            findings.extend(self._detect_api_routes_no_auth(ast, source_code, file_path))
            findings.extend(self._detect_ssr_ssrf(ast, source_code, file_path))
            findings.extend(self._detect_client_navigation_sensitive_data(ast, source_code, file_path))
        
        return findings
    
    def _detect_gssp_data_leakage(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect data leakage in getServerSideProps.
        
        Pattern: Returning sensitive data that becomes visible in page source
        """
        findings = []
        
        for node in self.parser.walk(ast):
            # Find getServerSideProps function
            if node.type in ('FunctionDeclaration', 'function_declaration', 
                           'VariableDeclarator', 'variable_declarator'):
                node_text = self.parser.get_node_text(node)
                
                if 'getServerSideProps' in node_text:
                    # Check for sensitive data in return statement
                    sensitive_patterns = [
                        r'apiKey',
                        r'secretKey',
                        r'privateKey',
                        r'password',
                        r'token(?!Id)',  # token but not tokenId
                        r'accessToken',
                        r'refreshToken',
                        r'auth(?!or)',  # auth but not author
                        r'secret',
                        r'credential',
                        r'env\.',
                        r'process\.env\.',
                        r'database',
                        r'dbUrl',
                        r'connectionString'
                    ]
                    
                    for pattern in sensitive_patterns:
                        if re.search(pattern, node_text, re.IGNORECASE):
                            # Check if it's directly in props return
                            if re.search(rf'props\s*:\s*\{{[^}}]*{pattern}', node_text, re.IGNORECASE):
                                line = node.start_point[0] + 1
                                
                                findings.append(Finding(
                                    vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                                    title='Next.js getServerSideProps Sensitive Data Leakage',
                                    description=(
                                        f'getServerSideProps returns sensitive data in props.\n\n'
                                        f'**Risk**: Data exposed in HTML page source and __NEXT_DATA__.\n'
                                        f'**Pattern**: Detected sensitive field matching: {pattern}\n\n'
                                        f'**Attack Scenario**:\n'
                                        f'1. Next.js serializes ALL props into __NEXT_DATA__ JSON in HTML\n'
                                        f'2. Attacker views page source: Ctrl+U or curl URL\n'
                                        f'3. Finds: <script id="__NEXT_DATA__">{{...props...}}</script>\n'
                                        f'4. Extracts API keys, tokens, secrets from public HTML\n\n'
                                        f'**Remediation**: Never return secrets/tokens in props. Use server-only code.'
                                    ),
                                    severity=Severity.CRITICAL,
                                    source_url=file_path,
                                    location=Location(file_path, line, line, node_text[:300]),
                                    metadata={
                                        'framework': 'Next.js',
                                        'vulnerability_class': 'getServerSideProps Data Leakage',
                                        'cwe': 'CWE-200',
                                        'owasp': 'A01:2021 - Broken Access Control',
                                        'nextjs_function': 'getServerSideProps',
                                        'sensitive_pattern': pattern,
                                        'exposure_vector': '__NEXT_DATA__ script in HTML'
                                    }
                                ))
                                break
        
        return findings
    
    def _detect_gsp_secrets_leakage(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect secrets in getStaticProps (bundled into client).
        
        Pattern: API keys, tokens in static props
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('FunctionDeclaration', 'function_declaration',
                           'VariableDeclarator', 'variable_declarator'):
                node_text = self.parser.get_node_text(node)
                
                if 'getStaticProps' in node_text:
                    # Check for direct env variable usage (will be bundled)
                    env_patterns = [
                        r'process\.env\.[A-Z_]+',
                        r'process\.env\[[\'"][A-Z_]+[\'"]\]'
                    ]
                    
                    for pattern in env_patterns:
                        matches = re.finditer(pattern, node_text)
                        for match in matches:
                            env_var = match.group(0)
                            
                            # Check if it's a public env var (NEXT_PUBLIC_* is safe)
                            if 'NEXT_PUBLIC_' not in env_var:
                                line = node.start_point[0] + 1
                                
                                findings.append(Finding(
                                    vulnerability_type=VulnerabilityType.HARDCODED_SECRET,
                                    title='Next.js getStaticProps Secret Bundled in Client',
                                    description=(
                                        f'getStaticProps uses server-side env variable: {env_var}\n\n'
                                        f'**Risk**: Environment variables bundled into client JavaScript.\n'
                                        f'**Why dangerous**: Next.js evaluates getStaticProps at build time.\n\n'
                                        f'**Attack Scenario**:\n'
                                        f'1. Developer uses {env_var} in getStaticProps\n'
                                        f'2. Next.js build inlines the VALUE at compile time\n'
                                        f'3. Secret appears in .next/static/*.js bundle\n'
                                        f'4. Attacker downloads JS bundle, finds hardcoded API key\n\n'
                                        f'**Remediation**: Use getServerSideProps or API routes for secrets.\n'
                                        f'**Safe alternative**: Only NEXT_PUBLIC_* vars should be in client.'
                                    ),
                                    severity=Severity.HIGH,
                                    source_url=file_path,
                                    location=Location(file_path, line, line, env_var),
                                    metadata={
                                        'framework': 'Next.js',
                                        'vulnerability_class': 'getStaticProps Secret Leakage',
                                        'cwe': 'CWE-798',
                                        'owasp': 'A02:2021 - Cryptographic Failures',
                                        'nextjs_function': 'getStaticProps',
                                        'env_variable': env_var,
                                        'bundled_at': 'build time'
                                    }
                                ))
        
        return findings
    
    def _detect_api_routes_no_auth(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect Next.js API routes without authentication.
        
        Pattern: /pages/api/*.js without auth checks
        """
        findings = []
        
        # Check if this is an API route file
        if '/pages/api/' not in file_path and '\\pages\\api\\' not in file_path:
            return findings
        
        # Find default export handler
        for node in self.parser.walk(ast):
            if node.type in ('FunctionDeclaration', 'function_declaration',
                           'ArrowFunctionExpression', 'arrow_function'):
                node_text = self.parser.get_node_text(node)
                
                # Check if it's an API handler (has req, res params)
                if re.search(r'\(.*req.*,.*res.*\)', node_text):
                    # Check for destructive operations without auth
                    destructive_operations = [
                        r'\.delete\(',
                        r'\.update\(',
                        r'\.create\(',
                        r'DELETE',
                        r'PUT',
                        r'POST',
                        r'PATCH'
                    ]
                    
                    auth_checks = [
                        r'verifyToken',
                        r'checkAuth',
                        r'authenticate',
                        r'authorize',
                        r'getSession',
                        r'getServerSession',
                        r'req\.session',
                        r'req\.user',
                        r'jwt\.verify',
                        r'middleware'
                    ]
                    
                    has_destructive_op = any(re.search(pattern, node_text) for pattern in destructive_operations)
                    has_auth_check = any(re.search(pattern, node_text) for pattern in auth_checks)
                    
                    if has_destructive_op and not has_auth_check:
                        line = node.start_point[0] + 1
                        
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                            title='Next.js API Route Without Authentication',
                            description=(
                                f'API route performs destructive operations without auth.\n\n'
                                f'**File**: {file_path}\n'
                                f'**Risk**: Unauthenticated access to sensitive operations.\n\n'
                                f'**Attack Scenario**:\n'
                                f'1. Attacker discovers API route: /api/users/delete\n'
                                f'2. Sends POST request without authentication\n'
                                f'3. API handler executes DELETE operation\n'
                                f'4. No authentication check → operation succeeds\n\n'
                                f'**Remediation**: Add authentication middleware:\n'
                                f'```javascript\n'
                                f'const session = await getServerSession(req, res, authOptions);\n'
                                f'if (!session) return res.status(401).json({{error: "Unauthorized"}});\n'
                                f'```'
                            ),
                            severity=Severity.CRITICAL,
                            source_url=file_path,
                            location=Location(file_path, line, line, node_text[:300]),
                            metadata={
                                'framework': 'Next.js',
                                'vulnerability_class': 'API Route No Authentication',
                                'cwe': 'CWE-306',
                                'owasp': 'A07:2021 - Identification and Authentication Failures',
                                'api_route': file_path,
                                'has_auth': False
                            }
                        ))
        
        return findings
    
    def _detect_ssr_ssrf(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect SSRF in getServerSideProps via user-controlled URLs.
        
        Pattern: fetch(req.query.url) in getServerSideProps
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('FunctionDeclaration', 'function_declaration',
                           'VariableDeclarator', 'variable_declarator'):
                node_text = self.parser.get_node_text(node)
                
                if 'getServerSideProps' in node_text:
                    # Check for fetch with user input
                    user_input_sources = [
                        r'context\.query\.',
                        r'context\.params\.',
                        r'req\.query\.',
                        r'req\.params\.',
                        r'query\.',
                        r'params\.'
                    ]
                    
                    fetch_patterns = [
                        r'fetch\s*\(',
                        r'axios\.',
                        r'http\.get',
                        r'https\.get'
                    ]
                    
                    has_user_input = any(re.search(pattern, node_text) for pattern in user_input_sources)
                    has_fetch = any(re.search(pattern, node_text) for pattern in fetch_patterns)
                    
                    if has_user_input and has_fetch:
                        # Check if URL validation exists
                        validation_patterns = [
                            r'allowedDomains',
                            r'whitelist',
                            r'isValidUrl',
                            r'validateUrl',
                            r'URL\(',
                            r'new URL\('
                        ]
                        
                        has_validation = any(re.search(pattern, node_text) for pattern in validation_patterns)
                        
                        if not has_validation:
                            line = node.start_point[0] + 1
                            
                            findings.append(Finding(
                                vulnerability_type=VulnerabilityType.SSRF,
                                title='Next.js Server-Side SSRF in getServerSideProps',
                                description=(
                                    'getServerSideProps fetches user-controlled URL without validation.\n\n'
                                    '**Risk**: Server-side request forgery from Next.js server.\n'
                                    '**Why critical**: Next.js server has internal network access.\n\n'
                                    '**Attack Scenario**:\n'
                                    '1. Attacker crafts URL: /page?url=http://169.254.169.254/latest/meta-data/\n'
                                    '2. getServerSideProps executes: fetch(context.query.url)\n'
                                    '3. Next.js server fetches AWS metadata service\n'
                                    '4. Leaks IAM credentials in response\n'
                                    '5. Or: Access internal services (Redis, DBs) via http://localhost\n\n'
                                    '**Remediation**: Validate URLs against allowlist:\n'
                                    '```javascript\n'
                                    'const allowedDomains = ["api.example.com"];\n'
                                    'const url = new URL(context.query.url);\n'
                                    'if (!allowedDomains.includes(url.hostname)) throw Error();\n'
                                    '```'
                                ),
                                severity=Severity.CRITICAL,
                                source_url=file_path,
                                location=Location(file_path, line, line, node_text[:300]),
                                metadata={
                                    'framework': 'Next.js',
                                    'vulnerability_class': 'SSR SSRF',
                                    'cwe': 'CWE-918',
                                    'owasp': 'A10:2021 - Server-Side Request Forgery',
                                    'nextjs_function': 'getServerSideProps',
                                    'user_input_detected': True,
                                    'url_validation': False
                                }
                            ))
        
        return findings
    
    def _detect_client_navigation_sensitive_data(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect sensitive data in router.push() URLs.
        
        Pattern: router.push with token/password in query string
        """
        findings = []
        
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee_name = self.parser.get_callee_name(node)
                
                if callee_name and ('router.push' in callee_name or 'Router.push' in callee_name):
                    # Extract URL argument
                    args = self.parser.get_call_arguments(node)
                    if args:
                        url_arg = self.parser.get_node_text(args[0])
                        
                        # Check for sensitive data in URL
                        sensitive_patterns = [
                            (r'token=', 'token'),
                            (r'password=', 'password'),
                            (r'apiKey=', 'apiKey'),
                            (r'secret=', 'secret'),
                            (r'key=', 'key'),
                            (r'accessToken=', 'accessToken')
                        ]
                        
                        for pattern, param_name in sensitive_patterns:
                            if re.search(pattern, url_arg):
                                line = node.start_point[0] + 1
                                
                                findings.append(Finding(
                                    vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                                    title='Next.js Router Sensitive Data in URL',
                                    description=(
                                        f'router.push includes sensitive parameter in URL: {param_name}\n\n'
                                        f'**Risk**: Sensitive data exposed in browser history and logs.\n'
                                        f'**URL**: {url_arg[:100]}\n\n'
                                        f'**Attack Scenario**:\n'
                                        f'1. Application navigates: router.push("/dashboard?token=abc123")\n'
                                        f'2. Token stored in browser history (never cleared)\n'
                                        f'3. Token logged in analytics, proxy logs, CDN logs\n'
                                        f'4. Attacker with physical access → browser history → steal token\n'
                                        f'5. Or: Leaked via Referer header when user clicks external link\n\n'
                                        f'**Remediation**: Use router state or cookies:\n'
                                        f'```javascript\n'
                                        f'router.push({{pathname: "/dashboard", query: {{id: 123}}}});\n'
                                        f'// Store token in httpOnly cookie or sessionStorage\n'
                                        f'```'
                                    ),
                                    severity=Severity.HIGH,
                                    source_url=file_path,
                                    location=Location(file_path, line, line, url_arg),
                                    metadata={
                                        'framework': 'Next.js',
                                        'vulnerability_class': 'Router Sensitive Data Exposure',
                                        'cwe': 'CWE-598',
                                        'owasp': 'A04:2021 - Insecure Design',
                                        'sensitive_parameter': param_name,
                                        'exposure_vectors': ['browser history', 'Referer header', 'server logs']
                                    }
                                ))
                                break
        
        return findings
