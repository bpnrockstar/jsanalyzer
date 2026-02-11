"""
Framework Detector - Identifies frontend frameworks and detects framework-specific vulnerabilities.

Detects:
- React: dangerouslySetInnerHTML, javascript: URI XSS in href, unescaped user input
- Vue: v-html directive, template injection
- Angular: [innerHTML] binding, bypassSecurityTrust* calls
- Svelte: @html directive

This module provides framework awareness for security analysis, treating
React/Vue/Angular/Svelte code differently from plain JavaScript.
"""

import logging
import re
import json
from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


class Framework(Enum):
    """Detected frontend framework."""
    REACT = "react"
    VUE = "vue"
    ANGULAR = "angular"
    SVELTE = "svelte"
    UNKNOWN = "unknown"
    VANILLA = "vanilla"  # Plain JavaScript


@dataclass
class FrameworkVulnerability:
    """Represents a framework-specific vulnerability."""
    framework: Framework
    vuln_type: str  # e.g., "dangerous_html", "js_uri_xss", "sanitizer_bypass"
    description: str
    severity: str  # critical, high, medium, low
    line: int
    column: int = 0
    code_snippet: str = ""
    sink_name: str = ""
    source_variable: Optional[str] = None
    recommendation: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework.value,
            "type": self.vuln_type,
            "description": self.description,
            "severity": self.severity,
            "location": {"line": self.line, "column": self.column},
            "code_snippet": self.code_snippet,
            "sink": self.sink_name,
            "source": self.source_variable,
            "recommendation": self.recommendation
        }


# ============================================================
# Framework Detection Patterns
# ============================================================

# Import patterns to detect frameworks
FRAMEWORK_IMPORT_PATTERNS = {
    Framework.REACT: [
        r'import\s+.*\s+from\s+["\']react["\']',
        r'import\s+React',
        r'require\s*\(\s*["\']react["\']\s*\)',
        r'from\s+["\']react["\']',
        r'import\s+.*\s+from\s+["\']react-dom["\']',
        r'React\.createElement',
        r'ReactDOM\.render',
        r'createRoot\s*\(',
        r'jsx\s*\(',  # JSX transform
    ],
    Framework.VUE: [
        r'import\s+.*\s+from\s+["\']vue["\']',
        r'import\s+Vue\b',
        r'require\s*\(\s*["\']vue["\']\s*\)',
        r'new\s+Vue\s*\(',
        r'createApp\s*\(',  # Vue 3
        r'defineComponent\s*\(',
        r'\.vue["\']',  # .vue file imports
        r'v-model\s*=',
        r'v-bind\s*:',
        r'@click\s*=',
    ],
    Framework.ANGULAR: [
        r'import\s+.*\s+from\s+["\']@angular',
        r'@Component\s*\(',
        r'@Injectable\s*\(',
        r'@NgModule\s*\(',
        r'@Directive\s*\(',
        r'@Pipe\s*\(',
        r'platformBrowserDynamic',
        r'\[ngIf\]',
        r'\[ngFor\]',
        r'\(click\)\s*=',
    ],
    Framework.SVELTE: [
        r'import\s+.*\s+from\s+["\']svelte',
        r'\.svelte["\']',
        r'<script\s+context\s*=\s*["\']module["\']',
        r'on:click\s*=',
        r'\$:\s+',  # Svelte reactive statement
        r'export\s+let\s+',  # Svelte props
    ],
}

# Package.json dependency patterns
PACKAGE_JSON_FRAMEWORKS = {
    "react": Framework.REACT,
    "react-dom": Framework.REACT,
    "react-scripts": Framework.REACT,
    "next": Framework.REACT,  # Next.js is React-based
    "gatsby": Framework.REACT,
    "vue": Framework.VUE,
    "nuxt": Framework.VUE,
    "vuex": Framework.VUE,
    "@vue/cli-service": Framework.VUE,
    "@angular/core": Framework.ANGULAR,
    "@angular/common": Framework.ANGULAR,
    "svelte": Framework.SVELTE,
    "@sveltejs/kit": Framework.SVELTE,
}


# ============================================================
# Framework-Specific Vulnerability Patterns
# ============================================================

@dataclass
class FrameworkSinkPattern:
    """Pattern for detecting framework-specific sinks."""
    framework: Framework
    name: str
    pattern: str
    description: str
    severity: str
    vuln_type: str
    recommendation: str
    compiled: re.Pattern = None
    
    def __post_init__(self):
        self.compiled = re.compile(self.pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)


# React-specific vulnerability patterns
REACT_SINK_PATTERNS = [
    # dangerouslySetInnerHTML - THE classic React XSS sink
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="dangerouslySetInnerHTML",
        pattern=r'dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\}\s*\}',
        description="React dangerouslySetInnerHTML allows raw HTML injection. If user input reaches this sink, it's XSS.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Never pass user input to dangerouslySetInnerHTML. Use DOMPurify.sanitize() if HTML is required."
    ),
    
    # javascript: URI in href (React doesn't prevent this!)
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="javascript_uri_href",
        pattern=r'href\s*=\s*\{([^}]+)\}',
        description="Dynamic href prop may allow javascript: URI XSS if user controls the value.",
        severity="high",
        vuln_type="js_uri_xss",
        recommendation="Validate URLs and block javascript: protocol. Use URL validation library."
    ),
    
    # href with template literal containing user input
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="href_template",
        pattern=r'href\s*=\s*\{`[^`]*\$\{([^}]+)\}[^`]*`\}',
        description="Template literal in href may allow javascript: URI XSS.",
        severity="high",
        vuln_type="js_uri_xss",
        recommendation="Sanitize user input before including in URLs. Validate protocol is http/https."
    ),
    
    # Unescaped variable in JSX (potential XSS if rendering HTML-like strings)
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="jsx_unescaped_expression",
        pattern=r'>\s*\{([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z_$][a-zA-Z0-9_$]*)*)\}\s*<',
        description="JSX expression rendering user input. React escapes by default, but verify data source.",
        severity="low",
        vuln_type="potential_xss",
        recommendation="React auto-escapes, but ensure the data doesn't bypass via dangerouslySetInnerHTML."
    ),
    
    # React Native WebView injection
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="webview_source",
        pattern=r'<WebView[^>]*source\s*=\s*\{\s*\{\s*html\s*:\s*([^}]+)\}',
        description="React Native WebView with dynamic HTML source is a direct XSS sink.",
        severity="critical",
        vuln_type="webview_injection",
        recommendation="Sanitize HTML content before passing to WebView. Consider using origin whitelists."
    ),
    
    # eval in React (still dangerous)
    FrameworkSinkPattern(
        framework=Framework.REACT,
        name="react_eval",
        pattern=r'\beval\s*\(\s*([^)]+)\)',
        description="eval() in React component - code execution sink.",
        severity="critical",
        vuln_type="code_execution",
        recommendation="Never use eval(). Use safe alternatives like JSON.parse() for data parsing."
    ),
]

# Vue-specific vulnerability patterns
VUE_SINK_PATTERNS = [
    # v-html directive - Vue's XSS sink
    FrameworkSinkPattern(
        framework=Framework.VUE,
        name="v-html",
        pattern=r'v-html\s*=\s*["\']([^"\']+)["\']',
        description="Vue v-html directive renders raw HTML. User input here is XSS.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Never bind user input to v-html. Use DOMPurify.sanitize() or text interpolation {{ }}."
    ),
    
    # Dynamic v-html binding
    FrameworkSinkPattern(
        framework=Framework.VUE,
        name="v-html_dynamic",
        pattern=r':v-html\s*=\s*["\']([^"\']+)["\']',
        description="Dynamic v-html binding with potential user input.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Sanitize with DOMPurify before using v-html."
    ),
    
    # Vue template injection (server-side template rendering)
    FrameworkSinkPattern(
        framework=Framework.VUE,
        name="vue_template_injection",
        pattern=r'template\s*:\s*[`"\'][^`"\']*\$\{([^}]+)\}',
        description="Dynamic Vue template may allow template injection.",
        severity="high",
        vuln_type="template_injection",
        recommendation="Never construct Vue templates from user input."
    ),
    
    # Vue compile() with user input
    FrameworkSinkPattern(
        framework=Framework.VUE,
        name="vue_compile",
        pattern=r'Vue\.compile\s*\(\s*([^)]+)\)',
        description="Vue.compile() with dynamic input can lead to template injection.",
        severity="critical",
        vuln_type="template_injection",
        recommendation="Never pass user input to Vue.compile()."
    ),
    
    # Dynamic component with user-controlled 'is' prop
    FrameworkSinkPattern(
        framework=Framework.VUE,
        name="dynamic_component",
        pattern=r':is\s*=\s*["\']([^"\']+)["\']',
        description="Dynamic component 'is' prop with user input may load malicious components.",
        severity="medium",
        vuln_type="component_injection",
        recommendation="Whitelist allowed component names. Never use user input directly."
    ),
]

# Angular-specific vulnerability patterns
ANGULAR_SINK_PATTERNS = [
    # [innerHTML] binding - Angular's XSS sink
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="innerHTML_binding",
        pattern=r'\[innerHTML\]\s*=\s*["\']([^"\']+)["\']',
        description="Angular [innerHTML] binding renders raw HTML. User input is XSS.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Use Angular's built-in sanitization or DomSanitizer.sanitize()."
    ),
    
    # [outerHTML] binding
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="outerHTML_binding",
        pattern=r'\[outerHTML\]\s*=\s*["\']([^"\']+)["\']',
        description="Angular [outerHTML] binding renders raw HTML.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Avoid outerHTML. Use safe content binding."
    ),
    
    # bypassSecurityTrustHtml - INTENTIONAL sanitizer bypass
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="bypassSecurityTrustHtml",
        pattern=r'bypassSecurityTrustHtml\s*\(\s*([^)]+)\)',
        description="Angular DomSanitizer bypass for HTML. User input here bypasses all protection!",
        severity="critical",
        vuln_type="sanitizer_bypass",
        recommendation="NEVER pass user input to bypassSecurityTrustHtml(). Audit all usages."
    ),
    
    # bypassSecurityTrustScript
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="bypassSecurityTrustScript",
        pattern=r'bypassSecurityTrustScript\s*\(\s*([^)]+)\)',
        description="Angular DomSanitizer bypass for scripts. Direct code execution risk!",
        severity="critical",
        vuln_type="sanitizer_bypass",
        recommendation="NEVER use bypassSecurityTrustScript with any external input."
    ),
    
    # bypassSecurityTrustUrl
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="bypassSecurityTrustUrl",
        pattern=r'bypassSecurityTrustUrl\s*\(\s*([^)]+)\)',
        description="Angular URL sanitizer bypass. May allow javascript: URLs.",
        severity="high",
        vuln_type="sanitizer_bypass",
        recommendation="Validate URLs before bypassing. Block javascript: and data: protocols."
    ),
    
    # bypassSecurityTrustResourceUrl
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="bypassSecurityTrustResourceUrl",
        pattern=r'bypassSecurityTrustResourceUrl\s*\(\s*([^)]+)\)',
        description="Angular resource URL bypass. May allow loading malicious resources.",
        severity="high",
        vuln_type="sanitizer_bypass",
        recommendation="Whitelist allowed resource domains."
    ),
    
    # bypassSecurityTrustStyle
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="bypassSecurityTrustStyle",
        pattern=r'bypassSecurityTrustStyle\s*\(\s*([^)]+)\)',
        description="Angular style sanitizer bypass. May allow CSS injection.",
        severity="medium",
        vuln_type="sanitizer_bypass",
        recommendation="Validate style values. Avoid user-controlled CSS."
    ),
    
    # ElementRef.nativeElement direct access
    FrameworkSinkPattern(
        framework=Framework.ANGULAR,
        name="nativeElement_innerHTML",
        pattern=r'\.nativeElement\s*\.\s*innerHTML\s*=',
        description="Direct DOM manipulation bypassing Angular's sanitization.",
        severity="high",
        vuln_type="dom_bypass",
        recommendation="Use Angular's Renderer2 instead of direct DOM access."
    ),
]

# Svelte-specific vulnerability patterns
SVELTE_SINK_PATTERNS = [
    # {@html} directive - Svelte's XSS sink
    FrameworkSinkPattern(
        framework=Framework.SVELTE,
        name="svelte_html",
        pattern=r'\{@html\s+([^}]+)\}',
        description="Svelte @html directive renders raw HTML. User input is XSS.",
        severity="critical",
        vuln_type="dangerous_html",
        recommendation="Never pass user input to @html. Use DOMPurify.sanitize()."
    ),
    
    # Dynamic action with user input
    FrameworkSinkPattern(
        framework=Framework.SVELTE,
        name="svelte_action",
        pattern=r'use:(\w+)\s*=\s*\{([^}]+)\}',
        description="Svelte action with dynamic parameter may be exploitable.",
        severity="medium",
        vuln_type="action_injection",
        recommendation="Validate action parameters from user input."
    ),
]


class FrameworkDetector:
    """
    Detects frontend frameworks and identifies framework-specific vulnerabilities.
    
    This provides framework awareness that generic JS analysis lacks.
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.detected_framework: Framework = Framework.UNKNOWN
        self.confidence: float = 0.0
        self.detection_evidence: List[str] = []
        self.vulnerabilities: List[FrameworkVulnerability] = []
        
        # Compile all patterns
        self._react_patterns = REACT_SINK_PATTERNS
        self._vue_patterns = VUE_SINK_PATTERNS
        self._angular_patterns = ANGULAR_SINK_PATTERNS
        self._svelte_patterns = SVELTE_SINK_PATTERNS
        
        # Combined framework sink patterns for taint engine integration
        self._all_framework_patterns = (
            self._react_patterns + 
            self._vue_patterns + 
            self._angular_patterns + 
            self._svelte_patterns
        )
    
    def detect_framework(self, source_code: str, package_json: Optional[str] = None) -> Framework:
        """
        Detect which frontend framework is being used.
        
        Args:
            source_code: JavaScript/JSX/TypeScript source code
            package_json: Optional package.json content for dependency analysis
            
        Returns:
            Detected Framework enum
        """
        self.detection_evidence = []
        framework_scores: Dict[Framework, int] = {f: 0 for f in Framework}
        
        # Method 1: Package.json analysis (most reliable)
        if package_json:
            try:
                pkg = json.loads(package_json)
                deps = {**pkg.get('dependencies', {}), **pkg.get('devDependencies', {})}
                
                for dep_name, framework in PACKAGE_JSON_FRAMEWORKS.items():
                    if dep_name in deps:
                        framework_scores[framework] += 10  # High confidence
                        self.detection_evidence.append(f"package.json: {dep_name}")
            except json.JSONDecodeError:
                logger.debug("Failed to parse package.json")
        
        # Method 2: Import pattern analysis
        for framework, patterns in FRAMEWORK_IMPORT_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, source_code)
                if matches:
                    framework_scores[framework] += len(matches)
                    self.detection_evidence.append(f"Import pattern: {pattern[:30]}...")
        
        # Find the framework with highest score
        max_score = max(framework_scores.values())
        if max_score == 0:
            self.detected_framework = Framework.VANILLA
            self.confidence = 1.0
            return self.detected_framework
        
        # Get winning framework
        for framework, score in framework_scores.items():
            if score == max_score:
                self.detected_framework = framework
                self.confidence = min(1.0, score / 20.0)  # Normalize to 0-1
                break
        
        logger.info(
            f"Detected framework: {self.detected_framework.value} "
            f"(confidence: {self.confidence:.1%})"
        )
        return self.detected_framework
    
    def detect_from_file_extension(self, filename: str) -> Optional[Framework]:
        """
        Quick detection based on file extension.
        
        Args:
            filename: The filename or path
            
        Returns:
            Framework or None if can't determine
        """
        ext = Path(filename).suffix.lower()
        
        extension_map = {
            '.jsx': Framework.REACT,
            '.tsx': Framework.REACT,  # Could be Angular too, but React more common
            '.vue': Framework.VUE,
            '.svelte': Framework.SVELTE,
        }
        
        return extension_map.get(ext)
    
    def analyze(self, source_code: str, filename: str = "", 
                package_json: Optional[str] = None) -> List[FrameworkVulnerability]:
        """
        Analyze source code for framework-specific vulnerabilities.
        
        Args:
            source_code: The source code to analyze
            filename: Optional filename for extension-based detection
            package_json: Optional package.json for dependency detection
            
        Returns:
            List of FrameworkVulnerability findings
        """
        self.vulnerabilities = []
        
        # Detect framework
        framework = self.detect_framework(source_code, package_json)
        
        # Also check file extension as hint
        if framework == Framework.UNKNOWN or framework == Framework.VANILLA:
            ext_framework = self.detect_from_file_extension(filename)
            if ext_framework:
                framework = ext_framework
                self.detected_framework = framework
        
        # Select appropriate patterns
        patterns: List[FrameworkSinkPattern] = []
        if framework == Framework.REACT:
            patterns = self._react_patterns
        elif framework == Framework.VUE:
            patterns = self._vue_patterns
        elif framework == Framework.ANGULAR:
            patterns = self._angular_patterns
        elif framework == Framework.SVELTE:
            patterns = self._svelte_patterns
        else:
            # Scan for all frameworks if unknown
            patterns = self._all_framework_patterns
        
        # Scan for vulnerabilities
        lines = source_code.split('\n')
        for pattern in patterns:
            for match in pattern.compiled.finditer(source_code):
                # Calculate line number
                line_num = source_code[:match.start()].count('\n') + 1
                column = match.start() - source_code.rfind('\n', 0, match.start())
                
                # Extract matched variable/expression
                groups = match.groups()
                source_var = groups[0] if groups else None
                
                # Get code snippet
                snippet_start = max(0, line_num - 2)
                snippet_end = min(len(lines), line_num + 1)
                code_snippet = '\n'.join(lines[snippet_start:snippet_end])
                
                vuln = FrameworkVulnerability(
                    framework=pattern.framework,
                    vuln_type=pattern.vuln_type,
                    description=pattern.description,
                    severity=pattern.severity,
                    line=line_num,
                    column=column,
                    code_snippet=code_snippet,
                    sink_name=pattern.name,
                    source_variable=source_var,
                    recommendation=pattern.recommendation
                )
                self.vulnerabilities.append(vuln)
                
                logger.debug(
                    f"Found {pattern.framework.value} vulnerability: "
                    f"{pattern.name} at line {line_num}"
                )
        
        return self.vulnerabilities
    
    def get_framework_sinks(self) -> Dict[str, Tuple[str, str]]:
        """
        Get framework-specific sinks for TaintEngine integration.
        
        Returns:
            Dict mapping sink name to (category, description)
        """
        sinks: Dict[str, Tuple[str, str]] = {}
        
        # React sinks
        sinks["dangerouslySetInnerHTML"] = ("xss", "React dangerous HTML injection")
        sinks["__html"] = ("xss", "React dangerouslySetInnerHTML value")
        
        # Vue sinks
        sinks["v-html"] = ("xss", "Vue raw HTML directive")
        sinks["Vue.compile"] = ("template_injection", "Vue template compilation")
        
        # Angular sinks
        sinks["[innerHTML]"] = ("xss", "Angular innerHTML binding")
        sinks["bypassSecurityTrustHtml"] = ("sanitizer_bypass", "Angular HTML sanitizer bypass")
        sinks["bypassSecurityTrustScript"] = ("sanitizer_bypass", "Angular script sanitizer bypass")
        sinks["bypassSecurityTrustUrl"] = ("sanitizer_bypass", "Angular URL sanitizer bypass")
        sinks["bypassSecurityTrustResourceUrl"] = ("sanitizer_bypass", "Angular resource URL bypass")
        sinks["bypassSecurityTrustStyle"] = ("sanitizer_bypass", "Angular style sanitizer bypass")
        sinks["nativeElement.innerHTML"] = ("xss", "Angular native element bypass")
        
        # Svelte sinks
        sinks["@html"] = ("xss", "Svelte raw HTML directive")
        
        return sinks
    
    def get_framework_sources(self) -> Dict[str, Tuple[str, str]]:
        """
        Get framework-specific sources for TaintEngine integration.
        
        Returns:
            Dict mapping source name to (taint_type, description)
        """
        sources: Dict[str, Tuple[str, str]] = {}
        
        # React sources (props, state from URL, etc.)
        sources["props."] = ("user_input", "React component props")
        sources["this.props."] = ("user_input", "React class component props")
        sources["useParams"] = ("url", "React Router URL params")
        sources["useSearchParams"] = ("url", "React Router search params")
        sources["useLocation"] = ("url", "React Router location")
        
        # Vue sources
        sources["$route.params"] = ("url", "Vue Router URL params")
        sources["$route.query"] = ("url", "Vue Router query params")
        sources["this.$route"] = ("url", "Vue Router object")
        
        # Angular sources
        sources["ActivatedRoute"] = ("url", "Angular route params")
        sources["queryParams"] = ("url", "Angular query params")
        sources["paramMap"] = ("url", "Angular param map")
        
        return sources
    
    def is_user_input_variable(self, var_name: str, source_code: str) -> bool:
        """
        Heuristically check if a variable likely contains user input.
        
        Args:
            var_name: Variable name to check
            source_code: Full source code for context
            
        Returns:
            True if variable likely contains user input
        """
        # Check if variable comes from common user input patterns
        user_input_patterns = [
            # React patterns
            rf'{var_name}\s*=\s*props\.',
            rf'{var_name}\s*=\s*this\.props\.',
            rf'{var_name}\s*=\s*useParams\s*\(',
            rf'{var_name}\s*=\s*useSearchParams\s*\(',
            rf'const\s*\{{\s*{var_name}\s*\}}\s*=\s*props',
            
            # Vue patterns
            rf'{var_name}\s*=\s*this\.\$route\.',
            rf'{var_name}\s*=\s*route\.(params|query)',
            
            # Angular patterns
            rf'{var_name}\s*=.*\.paramMap\.get',
            rf'{var_name}\s*=.*\.queryParams',
            
            # Generic patterns
            rf'{var_name}\s*=\s*.*location\.(hash|search|href)',
            rf'{var_name}\s*=\s*.*\.value',  # Input elements
            rf'{var_name}\s*=\s*.*URLSearchParams',
            rf'{var_name}\s*=\s*.*\.get\s*\(["\']',
        ]
        
        for pattern in user_input_patterns:
            if re.search(pattern, source_code, re.IGNORECASE):
                return True
        
        # Check variable naming conventions
        user_input_names = [
            'input', 'userInput', 'user_input', 'query', 'param', 'search',
            'data', 'content', 'html', 'text', 'value', 'url', 'link',
            'name', 'title', 'description', 'comment', 'message', 'body'
        ]
        
        var_lower = var_name.lower()
        for name in user_input_names:
            if name in var_lower:
                return True
        
        return False
    
    def get_summary(self) -> Dict[str, Any]:
        """Get analysis summary."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for vuln in self.vulnerabilities:
            severity_counts[vuln.severity] += 1
        
        return {
            "framework": self.detected_framework.value,
            "confidence": self.confidence,
            "evidence": self.detection_evidence,
            "total_vulnerabilities": len(self.vulnerabilities),
            "by_severity": severity_counts,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities]
        }


# ============================================================
# Integration helpers for TaintEngine
# ============================================================

def get_all_framework_sinks() -> Dict[str, Tuple[str, str]]:
    """Get all framework sinks for TaintEngine integration."""
    detector = FrameworkDetector()
    return detector.get_framework_sinks()


def get_all_framework_sources() -> Dict[str, Tuple[str, str]]:
    """Get all framework sources for TaintEngine integration."""
    detector = FrameworkDetector()
    return detector.get_framework_sources()


def get_framework_sink_patterns() -> List[FrameworkSinkPattern]:
    """Get all framework sink patterns for pattern-based detection."""
    return (
        REACT_SINK_PATTERNS +
        VUE_SINK_PATTERNS +
        ANGULAR_SINK_PATTERNS +
        SVELTE_SINK_PATTERNS
    )
