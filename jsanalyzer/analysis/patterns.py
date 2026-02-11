"""Vulnerability patterns for JavaScript analysis.

Enhanced patterns that handle:
- Minified code (no whitespace)
- Bracket notation (element["innerHTML"])
- Various coding styles and edge cases
- Framework-specific sinks (React, Vue, Angular, Svelte)
"""

from typing import Dict, List, Any, Tuple
from dataclasses import dataclass
import re


@dataclass
class Pattern:
    """Represents a vulnerability detection pattern."""
    name: str
    description: str
    regex: str
    severity: str
    category: str
    compiled: re.Pattern = None
    framework: str = "vanilla"  # vanilla, react, vue, angular, svelte
    
    def __post_init__(self):
        self.compiled = re.compile(self.regex, re.IGNORECASE | re.MULTILINE)


class VulnerabilityPatterns:
    """Collection of vulnerability detection patterns.
    
    Pattern Design Principles:
    1. Handle minified code (optional/flexible whitespace)
    2. Handle bracket notation (obj["prop"] and obj['prop'])
    3. Handle computed properties
    4. Be permissive to avoid false negatives
    """
    
    # DOM XSS Sinks - Enhanced to catch minified/bracket notation
    DOM_XSS_SINKS = [
        # innerHTML - multiple access patterns
        Pattern("innerHTML_dot", "Direct HTML injection (dot notation)", 
                r'\.innerHTML\s*=', "high", "dom_xss"),
        Pattern("innerHTML_bracket", "Direct HTML injection (bracket notation)", 
                r'\[(["\'])innerHTML\1\]\s*=', "high", "dom_xss"),
        Pattern("innerHTML_computed", "Direct HTML injection (computed)", 
                r'\[[^\]]*innerHTML[^\]]*\]\s*=', "medium", "dom_xss"),
        
        # outerHTML - multiple access patterns  
        Pattern("outerHTML_dot", "Direct HTML injection (dot notation)", 
                r'\.outerHTML\s*=', "high", "dom_xss"),
        Pattern("outerHTML_bracket", "Direct HTML injection (bracket notation)", 
                r'\[(["\'])outerHTML\1\]\s*=', "high", "dom_xss"),
        
        # document.write - flexible whitespace
        Pattern("document.write", "Document write sink", 
                r'document\s*\.\s*write\s*\(', "high", "dom_xss"),
        Pattern("document.writeln", "Document writeln sink", 
                r'document\s*\.\s*writeln\s*\(', "high", "dom_xss"),
        
        # eval - various forms
        Pattern("eval", "Eval execution", 
                r'\beval\s*\(', "critical", "dom_xss"),
        Pattern("eval_indirect", "Indirect eval", 
                r'\(\s*0\s*,\s*eval\s*\)', "critical", "dom_xss"),
        Pattern("eval_window", "Window eval", 
                r'window\s*\[\s*(["\'])eval\1\s*\]', "critical", "dom_xss"),
        
        # setTimeout/setInterval with string (code execution)
        Pattern("setTimeout_string", "setTimeout with string", 
                r'setTimeout\s*\(\s*["\']', "high", "dom_xss"),
        Pattern("setTimeout_var", "setTimeout with variable", 
                r'setTimeout\s*\(\s*[a-zA-Z_$]', "medium", "dom_xss"),
        Pattern("setInterval_string", "setInterval with string", 
                r'setInterval\s*\(\s*["\']', "high", "dom_xss"),
        Pattern("setInterval_var", "setInterval with variable", 
                r'setInterval\s*\(\s*[a-zA-Z_$]', "medium", "dom_xss"),
        
        # Function constructor
        Pattern("Function_constructor", "Function constructor", 
                r'new\s+Function\s*\(', "high", "dom_xss"),
        Pattern("Function_direct", "Direct Function call", 
                r'\bFunction\s*\(', "high", "dom_xss"),
        
        # insertAdjacentHTML
        Pattern("insertAdjacentHTML", "Insert adjacent HTML", 
                r'\.insertAdjacentHTML\s*\(', "high", "dom_xss"),
        Pattern("insertAdjacentHTML_bracket", "Insert adjacent HTML (bracket)", 
                r'\[(["\'])insertAdjacentHTML\1\]\s*\(', "high", "dom_xss"),
        
        # jQuery html() - various patterns
        Pattern("jquery_html_call", "jQuery html() with argument", 
                r'\.html\s*\([^)]+\)', "high", "dom_xss"),
        Pattern("jquery_append", "jQuery append", 
                r'\.\$?\s*append\s*\([^)]+\)', "medium", "dom_xss"),
        Pattern("jquery_prepend", "jQuery prepend", 
                r'\.\$?\s*prepend\s*\([^)]+\)', "medium", "dom_xss"),
        Pattern("jquery_after", "jQuery after", 
                r'\.\$?\s*after\s*\([^)]+\)', "medium", "dom_xss"),
        Pattern("jquery_before", "jQuery before", 
                r'\.\$?\s*before\s*\([^)]+\)', "medium", "dom_xss"),
        
        # DOM manipulation methods
        Pattern("createContextualFragment", "createContextualFragment", 
                r'\.createContextualFragment\s*\(', "high", "dom_xss"),
        Pattern("document_createElement_script", "Dynamic script creation",
                r'createElement\s*\(\s*(["\'])script\1\s*\)', "high", "dom_xss"),
    ]
    
    # DOM XSS Sources - Enhanced
    DOM_XSS_SOURCES = [
        Pattern("location.hash", "Location hash source", 
                r'location\s*\.\s*hash', "medium", "dom_xss_source"),
        Pattern("location.search", "Location search source", 
                r'location\s*\.\s*search', "medium", "dom_xss_source"),
        Pattern("location.href", "Location href source", 
                r'location\s*\.\s*href', "medium", "dom_xss_source"),
        Pattern("location_bracket", "Location bracket access",
                r'location\s*\[\s*(["\'])(hash|search|href|pathname)\1\s*\]', "medium", "dom_xss_source"),
        Pattern("document.URL", "Document URL source", 
                r'document\s*\.\s*URL', "medium", "dom_xss_source"),
        Pattern("document.documentURI", "Document URI source", 
                r'document\s*\.\s*documentURI', "medium", "dom_xss_source"),
        Pattern("document.referrer", "Document referrer source", 
                r'document\s*\.\s*referrer', "medium", "dom_xss_source"),
        Pattern("window.name", "Window name source", 
                r'window\s*\.\s*name', "medium", "dom_xss_source"),
        Pattern("postMessage", "PostMessage source", 
                r'\.addEventListener\s*\(\s*(["\'])message\1', "medium", "dom_xss_source"),
        Pattern("URLSearchParams", "URLSearchParams source",
                r'new\s+URLSearchParams', "medium", "dom_xss_source"),
        Pattern("url_get", "URL.get source",
                r'\.searchParams\s*\.\s*get\s*\(', "medium", "dom_xss_source"),
    ]
    
    # Prototype Pollution - Enhanced
    PROTOTYPE_POLLUTION = [
        Pattern("__proto__", "Prototype access", 
                r'__proto__', "high", "prototype_pollution"),
        Pattern("constructor.prototype", "Constructor prototype", 
                r'constructor\s*\.\s*prototype', "high", "prototype_pollution"),
        Pattern("prototype_bracket", "Prototype bracket access",
                r'\[(["\'])__proto__\1\]', "high", "prototype_pollution"),
        Pattern("constructor_bracket", "Constructor bracket access",
                r'\[(["\'])constructor\1\]', "high", "prototype_pollution"),
        Pattern("Object.assign", "Object.assign with user input", 
                r'Object\s*\.\s*assign\s*\([^,]+,\s*[^)]*\)', "medium", "prototype_pollution"),
        Pattern("Object.setPrototypeOf", "Object.setPrototypeOf",
                r'Object\s*\.\s*setPrototypeOf\s*\(', "high", "prototype_pollution"),
        Pattern("merge_deep", "Deep merge function", 
                r'\b(merge|extend|assign|deepMerge|deepAssign)\s*\(', "medium", "prototype_pollution"),
        Pattern("lodash_merge", "Lodash merge",
                r'_\s*\.\s*merge\s*\(', "medium", "prototype_pollution"),
        Pattern("lodash_set", "Lodash set (path injection)",
                r'_\s*\.\s*set\s*\(', "medium", "prototype_pollution"),
    ]
    
    # Hardcoded Secrets - Enhanced with more patterns
    HARDCODED_SECRETS = [
        Pattern("api_key", "API Key exposure", 
                r'["\']?(api[_-]?key|apikey)["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "high", "secrets"),
        Pattern("access_token", "Access token exposure", 
                r'["\']?(access[_-]?token)["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "high", "secrets"),
        Pattern("secret_key", "Secret key exposure", 
                r'["\']?(secret[_-]?key|secretkey)["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "critical", "secrets"),
        Pattern("aws_key", "AWS Access Key", 
                r'AKIA[0-9A-Z]{16}', "critical", "secrets"),
        Pattern("aws_secret", "AWS Secret Key",
                r'["\']?aws[_-]?secret[_-]?(access[_-]?)?key["\']?\s*[:=]\s*["\'][A-Za-z0-9/+=]{40}["\']', "critical", "secrets"),
        Pattern("jwt_token", "JWT token", 
                r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+', "high", "secrets"),
        Pattern("private_key", "Private key", 
                r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----', "critical", "secrets"),
        Pattern("github_token", "GitHub Token",
                r'gh[ps]_[a-zA-Z0-9]{36}', "critical", "secrets"),
        Pattern("github_oauth", "GitHub OAuth",
                r'gho_[a-zA-Z0-9]{36}', "critical", "secrets"),
        Pattern("slack_token", "Slack Token",
                r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', "critical", "secrets"),
        Pattern("stripe_key", "Stripe API Key",
                r'sk_live_[0-9a-zA-Z]{24}', "critical", "secrets"),
        Pattern("google_api", "Google API Key",
                r'AIza[0-9A-Za-z\-_]{35}', "high", "secrets"),
        Pattern("firebase_key", "Firebase Key",
                r'["\']?firebase[_-]?(api[_-]?)?key["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{20,}["\']', "high", "secrets"),
        Pattern("password_literal", "Hardcoded password",
                r'["\']?(password|passwd|pwd)["\']?\s*[:=]\s*["\'][^"\']{4,}["\']', "high", "secrets"),
        Pattern("bearer_token", "Bearer token",
                r'["\']Bearer\s+[a-zA-Z0-9_\-\.]+["\']', "high", "secrets"),
        Pattern("basic_auth", "Basic auth credentials",
                r'["\']Basic\s+[a-zA-Z0-9+/=]+["\']', "high", "secrets"),
    ]
    
    # Open Redirect - Enhanced
    OPEN_REDIRECT = [
        Pattern("location_assign", "Location assignment", 
                r'(location|window\.location)\s*=\s*[^;]+', "medium", "open_redirect"),
        Pattern("location_replace", "Location replace", 
                r'location\s*\.\s*replace\s*\([^)]+\)', "medium", "open_redirect"),
        Pattern("location_href", "Location href assignment", 
                r'location\s*\.\s*href\s*=', "medium", "open_redirect"),
        Pattern("location_assign_method", "Location assign method",
                r'location\s*\.\s*assign\s*\([^)]+\)', "medium", "open_redirect"),
        Pattern("window_open", "Window open",
                r'window\s*\.\s*open\s*\([^)]+\)', "medium", "open_redirect"),
        Pattern("meta_refresh", "Meta refresh redirect",
                r'<meta[^>]+http-equiv\s*=\s*["\']refresh["\']', "medium", "open_redirect"),
    ]
    
    # SSRF Patterns - Enhanced
    SSRF_PATTERNS = [
        Pattern("fetch_dynamic", "Dynamic fetch URL", 
                r'fetch\s*\(\s*[^"\'`\s][^)]*\)', "medium", "ssrf"),
        Pattern("fetch_template", "Fetch with template literal",
                r'fetch\s*\(\s*`[^`]*\$\{', "high", "ssrf"),
        Pattern("xhr_open", "XHR with dynamic URL", 
                r'\.open\s*\(\s*["\'][^"\']+["\']\s*,\s*[^"\'`]', "medium", "ssrf"),
        Pattern("axios_dynamic", "Axios with dynamic URL", 
                r'axios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*[^"\'`]', "medium", "ssrf"),
        Pattern("axios_baseurl", "Axios baseURL config",
                r'baseURL\s*:\s*[^"\'`\s]', "medium", "ssrf"),
        Pattern("request_dynamic", "Request with dynamic URL",
                r'\brequest\s*\(\s*[^"\'`\s]', "medium", "ssrf"),
        Pattern("http_get", "HTTP get with dynamic URL",
                r'https?\s*\.\s*get\s*\(\s*[^"\'`]', "medium", "ssrf"),
        Pattern("url_constructor", "URL constructor with variable",
                r'new\s+URL\s*\(\s*[^"\'`\s]', "medium", "ssrf"),
    ]
    
    # Insecure PostMessage - Enhanced
    POSTMESSAGE_PATTERNS = [
        Pattern("postmessage_wildcard", "PostMessage with wildcard origin", 
                r'\.postMessage\s*\([^,]+,\s*["\']?\*["\']?\s*\)', "high", "postmessage"),
        Pattern("postmessage_no_origin", "PostMessage without origin",
                r'\.postMessage\s*\([^,)]+\)', "medium", "postmessage"),
        Pattern("no_origin_check", "Message listener without origin check", 
                r'addEventListener\s*\(\s*["\']message["\'].*function[^}]+\}(?![^}]*origin)', "medium", "postmessage"),
        Pattern("event_data_direct", "Direct event.data usage",
                r'event\s*\.\s*data(?!\s*\.\s*origin)', "low", "postmessage"),
    ]
    
    # Command Injection patterns
    COMMAND_INJECTION = [
        Pattern("child_process_exec", "child_process exec",
                r'child_process\s*\.\s*exec\s*\(', "critical", "command_injection"),
        Pattern("exec_sync", "execSync",
                r'execSync\s*\(', "critical", "command_injection"),
        Pattern("spawn_shell", "spawn with shell",
                r'spawn\s*\([^)]+shell\s*:\s*true', "high", "command_injection"),
        Pattern("eval_require", "require with eval",
                r'require\s*\(\s*[^"\'`]', "medium", "command_injection"),
    ]
    
    # SQL Injection patterns (for Node.js backends)
    SQL_INJECTION = [
        Pattern("sql_template", "SQL template literal",
                r'(SELECT|INSERT|UPDATE|DELETE|DROP)[^`]*`[^`]*\$\{', "high", "sql_injection"),
        Pattern("sql_concat", "SQL string concatenation",
                r'(SELECT|INSERT|UPDATE|DELETE)[^+]*\+\s*[a-zA-Z_$]', "high", "sql_injection"),
        Pattern("query_dynamic", "Dynamic query parameter",
                r'\.query\s*\(\s*[^"\'`]', "medium", "sql_injection"),
    ]
    
    # ============================================================
    # FRAMEWORK-SPECIFIC SINKS
    # React, Vue, Angular, Svelte vulnerability patterns
    # ============================================================
    
    # React-specific sinks
    REACT_SINKS = [
        # dangerouslySetInnerHTML - THE classic React XSS sink
        Pattern("dangerouslySetInnerHTML", "React dangerous HTML injection",
                r'dangerouslySetInnerHTML\s*=\s*\{', "critical", "react_xss", framework="react"),
        Pattern("dangerouslySetInnerHTML_object", "React dangerous HTML with __html",
                r'__html\s*:\s*([^}]+)', "critical", "react_xss", framework="react"),
        
        # javascript: URI in href props (React doesn't block this!)
        Pattern("react_href_dynamic", "React dynamic href prop (potential javascript: XSS)",
                r'href\s*=\s*\{(?!["\'`]https?://)[^}]+\}', "high", "react_xss", framework="react"),
        Pattern("react_href_template", "React href with template literal",
                r'href\s*=\s*\{`[^`]*\$\{', "high", "react_xss", framework="react"),
        
        # React Native WebView
        Pattern("react_native_webview", "React Native WebView HTML injection",
                r'<WebView[^>]*source\s*=\s*\{\s*\{\s*html\s*:', "critical", "react_xss", framework="react"),
        
        # Dynamic component rendering
        Pattern("react_dynamic_component", "React dynamic component type",
                r'React\.createElement\s*\(\s*[a-zA-Z_$][^,)]*,', "medium", "react_component", framework="react"),
        
        # createRef innerHTML access
        Pattern("react_ref_innerhtml", "React ref innerHTML manipulation",
                r'\.current\s*\.\s*innerHTML\s*=', "high", "react_xss", framework="react"),
    ]
    
    # Vue-specific sinks
    VUE_SINKS = [
        # v-html directive - Vue's XSS sink
        Pattern("v-html", "Vue v-html directive (XSS sink)",
                r'v-html\s*=\s*["\']', "critical", "vue_xss", framework="vue"),
        Pattern("v-html_dynamic", "Vue dynamic v-html binding",
                r':v-html\s*=\s*["\']', "critical", "vue_xss", framework="vue"),
        
        # Vue.compile with user input
        Pattern("vue_compile", "Vue.compile() with dynamic template",
                r'Vue\.compile\s*\(', "critical", "vue_template_injection", framework="vue"),
        Pattern("vue_compile_options", "Vue compile in options",
                r'template\s*:\s*[^"\'`\s][^,}]+', "high", "vue_template_injection", framework="vue"),
        
        # Dynamic component :is binding
        Pattern("vue_dynamic_is", "Vue dynamic component :is",
                r':is\s*=\s*["\'][^"\']+["\']', "medium", "vue_component_injection", framework="vue"),
        
        # Vue 3 v-bind with potential XSS
        Pattern("vue_v_bind_html", "Vue v-bind with innerHTML",
                r'v-bind\s*:\s*innerHTML', "high", "vue_xss", framework="vue"),
        
        # render function with h() 
        Pattern("vue_render_innerhtml", "Vue render innerHTML",
                r'innerHTML\s*:\s*[^}]+\}', "high", "vue_xss", framework="vue"),
    ]
    
    # Angular-specific sinks  
    ANGULAR_SINKS = [
        # [innerHTML] binding - Angular's XSS sink (partially sanitized by default)
        Pattern("angular_innerHTML", "Angular [innerHTML] binding",
                r'\[innerHTML\]\s*=\s*["\']', "high", "angular_xss", framework="angular"),
        Pattern("angular_outerHTML", "Angular [outerHTML] binding",
                r'\[outerHTML\]\s*=\s*["\']', "high", "angular_xss", framework="angular"),
        
        # bypassSecurityTrust* - INTENTIONAL sanitizer bypasses (CRITICAL!)
        Pattern("bypassSecurityTrustHtml", "Angular HTML sanitizer bypass",
                r'bypassSecurityTrustHtml\s*\(', "critical", "angular_bypass", framework="angular"),
        Pattern("bypassSecurityTrustScript", "Angular script sanitizer bypass",
                r'bypassSecurityTrustScript\s*\(', "critical", "angular_bypass", framework="angular"),
        Pattern("bypassSecurityTrustUrl", "Angular URL sanitizer bypass",
                r'bypassSecurityTrustUrl\s*\(', "high", "angular_bypass", framework="angular"),
        Pattern("bypassSecurityTrustResourceUrl", "Angular resource URL bypass",
                r'bypassSecurityTrustResourceUrl\s*\(', "high", "angular_bypass", framework="angular"),
        Pattern("bypassSecurityTrustStyle", "Angular style sanitizer bypass",
                r'bypassSecurityTrustStyle\s*\(', "medium", "angular_bypass", framework="angular"),
        
        # ElementRef.nativeElement - Direct DOM bypass
        Pattern("angular_nativeElement", "Angular nativeElement direct access",
                r'\.nativeElement\s*\.\s*innerHTML\s*=', "high", "angular_dom_bypass", framework="angular"),
        Pattern("angular_nativeElement_outerHTML", "Angular nativeElement outerHTML",
                r'\.nativeElement\s*\.\s*outerHTML\s*=', "high", "angular_dom_bypass", framework="angular"),
        
        # Renderer2 bypasses
        Pattern("angular_renderer_property", "Angular Renderer2 setProperty innerHTML",
                r'setProperty\s*\([^,]+,\s*["\']innerHTML["\']', "high", "angular_dom_bypass", framework="angular"),
    ]
    
    # Svelte-specific sinks
    SVELTE_SINKS = [
        # {@html} directive - Svelte's XSS sink
        Pattern("svelte_html", "Svelte @html directive (XSS sink)",
                r'\{@html\s+', "critical", "svelte_xss", framework="svelte"),
        
        # Dynamic action parameters
        Pattern("svelte_action_param", "Svelte action with dynamic parameter",
                r'use:\w+\s*=\s*\{[^}]+\}', "medium", "svelte_action", framework="svelte"),
        
        # Binding to innerHTML via bind:innerHTML
        Pattern("svelte_bind_innerHTML", "Svelte bind:innerHTML",
                r'bind:innerHTML\s*=', "high", "svelte_xss", framework="svelte"),
    ]
    
    @classmethod
    def get_all_patterns(cls) -> List[Pattern]:
        """Get all vulnerability patterns."""
        return (
            cls.DOM_XSS_SINKS +
            cls.DOM_XSS_SOURCES +
            cls.PROTOTYPE_POLLUTION +
            cls.HARDCODED_SECRETS +
            cls.OPEN_REDIRECT +
            cls.SSRF_PATTERNS +
            cls.POSTMESSAGE_PATTERNS +
            cls.COMMAND_INJECTION +
            cls.SQL_INJECTION +
            cls.REACT_SINKS +
            cls.VUE_SINKS +
            cls.ANGULAR_SINKS +
            cls.SVELTE_SINKS
        )
    
    @classmethod
    def get_patterns_by_category(cls, category: str) -> List[Pattern]:
        """Get patterns filtered by category."""
        return [p for p in cls.get_all_patterns() if p.category == category]
    
    @classmethod
    def get_high_severity_patterns(cls) -> List[Pattern]:
        """Get patterns with high or critical severity."""
        return [p for p in cls.get_all_patterns() if p.severity in ('high', 'critical')]
    
    @classmethod
    def get_framework_patterns(cls, framework: str) -> List[Pattern]:
        """
        Get patterns for a specific framework.
        
        Args:
            framework: One of 'react', 'vue', 'angular', 'svelte', 'vanilla'
            
        Returns:
            List of patterns for that framework plus vanilla JS patterns
        """
        framework = framework.lower()
        # Always include vanilla patterns plus framework-specific
        return [p for p in cls.get_all_patterns() 
                if p.framework in ('vanilla', framework)]
    
    @classmethod
    def get_all_framework_sinks(cls) -> List[Pattern]:
        """Get all framework-specific sink patterns."""
        return (
            cls.REACT_SINKS +
            cls.VUE_SINKS +
            cls.ANGULAR_SINKS +
            cls.SVELTE_SINKS
        )
    
    @classmethod 
    def get_framework_sink_names(cls) -> Dict[str, Tuple[str, str]]:
        """
        Get framework sink names for TaintEngine integration.
        
        Returns:
            Dict mapping sink name to (category, framework)
        """
        sinks: Dict[str, Tuple[str, str]] = {}
        
        # React
        sinks["dangerouslySetInnerHTML"] = ("xss", "react")
        sinks["__html"] = ("xss", "react")
        
        # Vue
        sinks["v-html"] = ("xss", "vue")
        sinks["Vue.compile"] = ("template_injection", "vue")
        
        # Angular
        sinks["[innerHTML]"] = ("xss", "angular")
        sinks["bypassSecurityTrustHtml"] = ("sanitizer_bypass", "angular")
        sinks["bypassSecurityTrustScript"] = ("sanitizer_bypass", "angular")
        sinks["bypassSecurityTrustUrl"] = ("sanitizer_bypass", "angular")
        sinks["bypassSecurityTrustResourceUrl"] = ("sanitizer_bypass", "angular")
        sinks["bypassSecurityTrustStyle"] = ("sanitizer_bypass", "angular")
        sinks["nativeElement.innerHTML"] = ("xss", "angular")
        
        # Svelte
        sinks["@html"] = ("xss", "svelte")
        
        return sinks
