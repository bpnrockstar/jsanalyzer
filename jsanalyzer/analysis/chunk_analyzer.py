"""
Webpack/Vite Chunk Analyzer.

Analyzes webpack/vite chunk files to discover:
- Hidden admin routes
- Feature flags and unreleased features
- API endpoint mappings
- Lazy-loaded sensitive components
"""

import logging
import re
import json
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from pathlib import Path

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


@dataclass
class ChunkInfo:
    """Information about a webpack/vite chunk."""
    chunk_id: str
    file_name: str
    routes: List[str] = field(default_factory=list)
    components: List[str] = field(default_factory=list)
    api_calls: List[str] = field(default_factory=list)
    feature_flags: List[str] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    is_admin: bool = False
    is_lazy: bool = False


@dataclass
class HiddenRoute:
    """Represents a discovered hidden route."""
    path: str
    component: str
    chunk_id: str
    is_admin: bool
    is_protected: bool
    requires_auth: bool
    line_number: int
    code_context: str


class ChunkAnalyzer:
    """
    Analyzes Webpack/Vite chunks to discover hidden functionality.
    
    HIGH VALUE for bug bounties:
    - Hidden admin routes = privilege escalation
    - Unreleased features = early access to bugs
    - Lazy-loaded components = often less tested
    """
    
    # Webpack/Vite patterns
    CHUNK_PATTERNS = {
        "webpackJsonp": r'webpackJsonp[a-z]*\s*\(\s*\[[^\]]*\]\s*,\s*\{([^}]+)\}',
        "webpackChunk": r'self\["webpackChunk[^"]*"\]\s*=\s*self\["webpackChunk[^"]*"\]\s*\|\|\s*\[\]',
        "viteChunk": r'import\s*\{[^}]+\}\s*from\s*[\'"]\.\/[a-zA-Z0-9_-]+\.js[\'"]',
        "dynamicImport": r'import\s*\(\s*[\'"`]([^\'"`]+)[\'"`]\s*\)',
    }
    
    # Route patterns for different frameworks
    ROUTE_PATTERNS = {
        # React Router
        "react_route": [
            r'<Route[^>]*path\s*=\s*[\'"]([^\'"]+)[\'"]',
            r'path:\s*[\'"]([^\'"]+)[\'"]',
            r'to:\s*[\'"]([^\'"]+)[\'"]',
            r'navigate\s*\(\s*[\'"]([^\'"]+)[\'"]',
        ],
        # Vue Router
        "vue_route": [
            r'path:\s*[\'"]([^\'"]+)[\'"]',
            r'\$router\.push\s*\(\s*[\'"]([^\'"]+)[\'"]',
            r'router\.push\s*\(\s*\{[^}]*path:\s*[\'"]([^\'"]+)[\'"]',
        ],
        # Angular
        "angular_route": [
            r'path:\s*[\'"]([^\'"]+)[\'"].*component:',
            r'routerLink\s*=\s*[\'"]([^\'"]+)[\'"]',
            r'router\.navigate\s*\(\s*\[[\'"]([^\'"]+)[\'"]',
        ],
        # Next.js
        "nextjs_route": [
            r'href\s*=\s*[\'"]([^\'"]+)[\'"]',
            r'router\.push\s*\(\s*[\'"]([^\'"]+)[\'"]',
            r'useRouter.*pathname.*[\'"]([^\'"]+)[\'"]',
        ],
    }
    
    # Admin/sensitive route indicators
    ADMIN_INDICATORS = [
        r'/admin', r'/dashboard', r'/manage', r'/settings',
        r'/internal', r'/private', r'/backoffice', r'/console',
        r'/superuser', r'/moderator', r'/staff', r'/debug',
        r'/config', r'/system', r'/api-docs', r'/swagger',
    ]
    
    # Feature flag patterns
    FEATURE_FLAG_PATTERNS = [
        r'(?:FEATURE|FLAG|ENABLE|SHOW|HIDE)_([A-Z_]+)',
        r'(?:feature|flag|toggle)[Ss]?\[[\'"](\w+)[\'"]\]',
        r'isFeatureEnabled\s*\(\s*[\'"](\w+)[\'"]',
        r'launchDarkly|splitio|optimizely|unleash',
        r'__(?:DEV|PROD|DEBUG)__',
    ]
    
    def __init__(self):
        self.chunks: List[ChunkInfo] = []
        self.routes: List[HiddenRoute] = []
        self.source_code: str = ""
    
    def analyze(self, source_code: Any, file_path: str = "unknown") -> Dict[str, Any]:
        """
        Analyze JavaScript chunk for hidden routes and features.
        
        Returns:
            Analysis results including routes, features, and findings
        """
        # Handle ParsedFile or string
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
        
        self.routes = []
        chunk_info = self._analyze_chunk(file_path)
        
        # Extract routes
        routes = self._extract_routes(file_path)
        
        # Extract feature flags
        feature_flags = self._extract_feature_flags()
        
        # Generate findings
        findings = self._generate_findings(routes, feature_flags, file_path)
        
        return {
            "chunk_info": {
                "file": file_path,
                "is_webpack": self._is_webpack_bundle(),
                "is_vite": self._is_vite_bundle(),
                "chunk_ids": chunk_info,
            },
            "routes": [self._route_to_dict(r) for r in routes],
            "admin_routes": [self._route_to_dict(r) for r in routes if r.is_admin],
            "feature_flags": feature_flags,
            "findings": findings,
            "summary": {
                "total_routes": len(routes),
                "admin_routes": len([r for r in routes if r.is_admin]),
                "protected_routes": len([r for r in routes if r.is_protected]),
                "feature_flags": len(feature_flags),
            }
        }
    
    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detector interface - returns findings only."""
        result = self.analyze(source_code, file_path)
        return result["findings"]
    
    def _is_webpack_bundle(self) -> bool:
        """Check if this is a webpack bundle."""
        return any(
            pattern in self.source_code 
            for pattern in ['webpackJsonp', 'webpackChunk', '__webpack_require__']
        )
    
    def _is_vite_bundle(self) -> bool:
        """Check if this is a Vite bundle."""
        return 'vite' in self.source_code.lower() or '/@vite/' in self.source_code
    
    def _analyze_chunk(self, file_path: str) -> List[str]:
        """Analyze chunk IDs and structure."""
        chunk_ids = []
        
        # Extract webpack chunk IDs
        for match in re.finditer(r'webpackChunk[a-zA-Z_]*\[\d+\]', self.source_code):
            chunk_ids.append(match.group())
        
        # Extract named chunks
        for match in re.finditer(r'[\'"]chunk-([a-zA-Z0-9_-]+)[\'"]', self.source_code):
            chunk_ids.append(match.group(1))
        
        return list(set(chunk_ids))
    
    def _extract_routes(self, file_path: str) -> List[HiddenRoute]:
        """Extract all routes from the code."""
        routes: List[HiddenRoute] = []
        seen_paths: Set[str] = set()
        lines = self.source_code.split('\n')
        
        for framework, patterns in self.ROUTE_PATTERNS.items():
            for pattern in patterns:
                try:
                    for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                        path = match.group(1)
                        
                        # Skip non-route paths
                        if not path.startswith('/') or path.startswith('//'):
                            continue
                        
                        # Skip static assets
                        if any(ext in path for ext in ['.js', '.css', '.png', '.jpg', '.svg']):
                            continue
                        
                        # Deduplicate
                        if path in seen_paths:
                            continue
                        seen_paths.add(path)
                        
                        line_num = self.source_code[:match.start()].count('\n') + 1
                        start = max(0, line_num - 2)
                        end = min(len(lines), line_num + 3)
                        code_context = '\n'.join(lines[start:end])
                        
                        # Analyze route characteristics
                        is_admin = any(re.search(ind, path, re.IGNORECASE) for ind in self.ADMIN_INDICATORS)
                        is_protected = self._is_protected_route(code_context)
                        requires_auth = self._requires_auth(code_context)
                        
                        # Try to find component name
                        component = self._extract_component(code_context)
                        
                        routes.append(HiddenRoute(
                            path=path,
                            component=component,
                            chunk_id=self._get_chunk_id(code_context),
                            is_admin=is_admin,
                            is_protected=is_protected,
                            requires_auth=requires_auth,
                            line_number=line_num,
                            code_context=code_context
                        ))
                except re.error as e:
                    logger.debug(f"Regex error: {e}")
        
        return routes
    
    def _is_protected_route(self, context: str) -> bool:
        """Check if route has protection."""
        protection_patterns = [
            r'PrivateRoute', r'ProtectedRoute', r'AuthRoute',
            r'requireAuth', r'isAuthenticated', r'canActivate',
            r'authGuard', r'RoleGuard', r'PermissionGuard',
        ]
        return any(re.search(p, context, re.IGNORECASE) for p in protection_patterns)
    
    def _requires_auth(self, context: str) -> bool:
        """Check if route requires authentication."""
        auth_patterns = [
            r'auth', r'login', r'session', r'token',
            r'isLoggedIn', r'currentUser', r'authenticated',
        ]
        return any(re.search(p, context, re.IGNORECASE) for p in auth_patterns)
    
    def _extract_component(self, context: str) -> str:
        """Extract component name from route definition."""
        patterns = [
            r'component:\s*(\w+)',
            r'element:\s*<(\w+)',
            r'lazy\s*\(\s*\(\)\s*=>\s*import\s*\([\'"].*?([^/\'"]+)[\'"]',
            r'Component:\s*(\w+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, context)
            if match:
                return match.group(1)
        return ""
    
    def _get_chunk_id(self, context: str) -> str:
        """Extract chunk ID from context."""
        match = re.search(r'chunk[_-]?(\w+)', context, re.IGNORECASE)
        return match.group(1) if match else ""
    
    def _extract_feature_flags(self) -> List[Dict[str, Any]]:
        """Extract feature flags from code."""
        flags: List[Dict[str, Any]] = []
        seen_flags: Set[str] = set()
        
        for pattern in self.FEATURE_FLAG_PATTERNS:
            try:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    flag_name = match.group(1) if match.lastindex else match.group()
                    
                    if flag_name in seen_flags:
                        continue
                    seen_flags.add(flag_name)
                    
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    
                    flags.append({
                        "name": flag_name,
                        "line": line_num,
                        "pattern": pattern[:30],
                        "is_enabled": self._check_flag_enabled(flag_name),
                    })
            except re.error:
                pass
        
        return flags
    
    def _check_flag_enabled(self, flag_name: str) -> Optional[bool]:
        """Try to determine if a flag is enabled."""
        # Look for assignment
        pattern = rf'{flag_name}\s*[:=]\s*(true|false|[\'"]?\w+[\'"]?)'
        match = re.search(pattern, self.source_code, re.IGNORECASE)
        if match:
            value = match.group(1).lower().strip('\'"')
            if value == 'true':
                return True
            elif value == 'false':
                return False
        return None
    
    def _generate_findings(self, routes: List[HiddenRoute], 
                          feature_flags: List[Dict], file_path: str) -> List[Finding]:
        """Generate security findings from discovered data."""
        findings: List[Finding] = []
        
        # Admin routes
        for route in routes:
            if route.is_admin:
                severity = Severity.HIGH if not route.is_protected else Severity.MEDIUM
                
                finding = Finding(
                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                    title=f"🔐 Hidden Admin Route: {route.path}",
                    description=f"Admin route discovered in JavaScript bundle.\n\n**Route:** `{route.path}`\n**Component:** `{route.component}`\n**Protected:** {route.is_protected}\n**Requires Auth:** {route.requires_auth}\n\n**Code:**\n```javascript\n{route.code_context}\n```",
                    severity=severity,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=route.line_number,
                        line_end=route.line_number + 5,
                        code_snippet=route.code_context
                    ),
                    metadata={
                        "vuln_subtype": "hidden_admin_route",
                        "route_path": route.path,
                        "component": route.component,
                        "is_protected": route.is_protected,
                        "bounty_tip": f"1. Try accessing {route.path} directly\n2. If protected client-side, try API calls\n3. Check if protection is only frontend",
                        "estimated_bounty": "$500 - $5,000+"
                    }
                )
                findings.append(finding)
        
        # Feature flags (potential hidden features)
        sensitive_flags = [f for f in feature_flags 
                         if any(kw in f["name"].lower() 
                               for kw in ['admin', 'beta', 'test', 'debug', 'internal', 'premium'])]
        
        for flag in sensitive_flags:
            finding = Finding(
                vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
                title=f"🚩 Sensitive Feature Flag: {flag['name']}",
                description=f"Potentially sensitive feature flag discovered.\n\n**Flag:** `{flag['name']}`\n**Status:** {'Enabled' if flag['is_enabled'] else 'Disabled' if flag['is_enabled'] is False else 'Unknown'}",
                severity=Severity.LOW,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=flag["line"],
                    line_end=flag["line"] + 1,
                    code_snippet=flag["name"]
                ),
                metadata={
                    "vuln_subtype": "feature_flag",
                    "flag_name": flag["name"],
                    "bounty_tip": "Try enabling this flag in localStorage or cookies to access hidden features",
                }
            )
            findings.append(finding)
        
        return findings
    
    def _route_to_dict(self, route: HiddenRoute) -> Dict[str, Any]:
        """Convert route to dictionary."""
        return {
            "path": route.path,
            "component": route.component,
            "chunk_id": route.chunk_id,
            "is_admin": route.is_admin,
            "is_protected": route.is_protected,
            "requires_auth": route.requires_auth,
            "line": route.line_number,
        }
    
    def get_route_tree(self, routes: List[HiddenRoute]) -> Dict[str, Any]:
        """Build a route tree structure."""
        tree: Dict[str, Any] = {}
        
        for route in routes:
            parts = route.path.strip('/').split('/')
            current = tree
            
            for part in parts:
                if part not in current:
                    current[part] = {"_routes": [], "_children": {}}
                current = current[part]["_children"]
        
        return tree
