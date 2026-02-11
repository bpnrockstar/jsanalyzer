"""
TaintEngine - Tracks data flow from Sources to Sinks.
Implements taint propagation for vulnerability detection.

Enhanced Features:
- rules.yaml-driven: Sources, sinks, sanitizers, safe receivers loaded from YAML
- Proper sanitizer wrapping detection (not just text presence)
- Interprocedural taint tracking through function calls
- Scope-aware variable tracking
- Control flow graph for accurate data flow analysis
"""

import logging
import os
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import yaml

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


class TaintType(Enum):
    """Types of taint sources."""
    URL = "url"
    STORAGE = "storage"
    DOM = "dom"
    POSTMESSAGE = "postmessage"
    USER_INPUT = "user_input"
    ZIP_ENTRY = "zip_entry"
    UNKNOWN = "unknown"


@dataclass
class TaintSource:
    """Represents a taint source in the code."""
    name: str
    taint_type: TaintType
    node: ASTNode
    line: int
    description: str
    js_type: str = "unknown"  # PHASE 2: Type inference ("array", "string", "db_collection", etc.)


@dataclass
class TaintSink:
    """Represents a dangerous sink."""
    name: str
    category: str  # xss, eval, redirect, etc.
    node: ASTNode
    line: int
    description: str


@dataclass
class TaintFlow:
    """Represents a taint flow from source to sink."""
    source: TaintSource
    sink: TaintSink
    path: List[ASTNode]
    sanitizers_found: List[str] = field(default_factory=list)
    is_sanitized: bool = False
    confidence: float = 0.0
    # NEW: Track the actual sanitization context
    sanitization_valid: bool = False
    sanitization_reason: str = ""


@dataclass
class FunctionScope:
    """Tracks a function's scope for interprocedural analysis."""
    name: str
    params: List[str]
    tainted_params: Set[int] = field(default_factory=set)  # Indices of tainted params
    returns_tainted: bool = False
    node: Optional[ASTNode] = None


@dataclass
class SanitizationContext:
    """Tracks sanitization context for proper wrapping detection."""
    sanitizer_name: str
    wraps_variable: str
    line: int
    is_valid: bool = True  # Is the sanitizer actually applied?


# ============================================================
# SCOPE MANAGEMENT - CRITICAL FIX FOR MINIFIED CODE
# ============================================================

@dataclass
class Scope:
    """
    Represents a lexical scope (function, block, etc).
    Variables declared in one scope don't interfere with other scopes.

    CRITICAL FIX: This prevents treating var 'a' in func A and 'a' in func B
    as the same variable (which was causing 692 false positives).
    """
    id: str  # Unique scope identifier
    scope_type: str  # "global", "function", "block", "loop"
    parent: Optional['Scope'] = None
    variables: Dict[str, TaintSource] = field(default_factory=dict)  # Local variables
    children: List['Scope'] = field(default_factory=list)
    line_start: int = 0
    line_end: int = 0

    def declare_variable(self, name: str, source: TaintSource) -> None:
        """Declare a variable in this scope."""
        self.variables[name] = source

    def get_variable(self, name: str) -> Optional[TaintSource]:
        """Get variable from this scope or parent scopes (scope chain lookup)."""
        if name in self.variables:
            return self.variables[name]

        # Look up the scope chain to parent
        if self.parent:
            return self.parent.get_variable(name)

        return None

    def has_variable(self, name: str) -> bool:
        """Check if variable exists in any scope in the chain."""
        return self.get_variable(name) is not None

    def get_local_variable(self, name: str) -> Optional[TaintSource]:
        """Get only from THIS scope, not parents."""
        return self.variables.get(name)

    def is_child_of(self, other_scope: 'Scope') -> bool:
        """Check if this scope is descended from other_scope."""
        current = self.parent
        while current:
            if current == other_scope:
                return True
            current = current.parent
        return False


class ScopeStack:
    """
    Manages a stack of scopes for scope-aware variable tracking.

    When entering a function: push new scope
    When exiting a function: pop scope
    Variables are looked up through the scope chain

    This is the CRITICAL FIX for false positives on minified code.
    """

    def __init__(self):
        self.global_scope = Scope(
            id="global",
            scope_type="global",
            parent=None
        )
        self.scope_stack: List[Scope] = [self.global_scope]
        self.scope_counter = 0

    @property
    def current_scope(self) -> Scope:
        """Get the current active scope."""
        return self.scope_stack[-1] if self.scope_stack else self.global_scope

    def push_scope(self, scope_type: str = "function", line_start: int = 0) -> Scope:
        """
        Enter a new scope (push onto stack).

        Args:
            scope_type: Type of scope (function, block, loop, etc)
            line_start: Starting line number of this scope

        Returns:
            The newly created scope
        """
        self.scope_counter += 1
        new_scope = Scope(
            id=f"{scope_type}_{self.scope_counter}",
            scope_type=scope_type,
            parent=self.current_scope,
            line_start=line_start
        )
        self.current_scope.children.append(new_scope)
        self.scope_stack.append(new_scope)
        return new_scope

    def pop_scope(self, line_end: int = 0) -> Optional[Scope]:
        """
        Exit the current scope (pop from stack).

        Args:
            line_end: Ending line number of this scope

        Returns:
            The scope that was exited
        """
        if len(self.scope_stack) > 1:
            scope = self.scope_stack.pop()
            scope.line_end = line_end
            return scope
        return None

    def declare_variable(self, name: str, source: TaintSource) -> None:
        """Declare a variable in the current scope."""
        self.current_scope.declare_variable(name, source)

    def get_variable(self, name: str) -> Optional[TaintSource]:
        """
        Get a variable from current scope or parent scopes.

        This implements proper scope chain lookup (lexical scoping).
        """
        return self.current_scope.get_variable(name)

    def has_variable(self, name: str) -> bool:
        """Check if variable exists in current scope chain."""
        return self.current_scope.has_variable(name)

    def reset(self):
        """Reset the scope stack."""
        self.global_scope = Scope(
            id="global",
            scope_type="global",
            parent=None
        )
        self.scope_stack = [self.global_scope]
        self.scope_counter = 0


# ============================================================
# RULES.YAML LOADER — externalised sources / sinks / sanitizers
# ============================================================

_TAINT_TYPE_MAP = {
    "url": TaintType.URL,
    "storage": TaintType.STORAGE,
    "dom": TaintType.DOM,
    "postmessage": TaintType.POSTMESSAGE,
    "user_input": TaintType.USER_INPUT,
    "zip_entry": TaintType.ZIP_ENTRY,
}


def _find_rules_yaml() -> Optional[str]:
    """Locate rules.yaml: env var → project root → None."""
    env = os.environ.get("JSANALYZER_RULES_PATH")
    if env and os.path.isfile(env):
        return env
    # Walk up from this file to find project root
    here = Path(__file__).resolve().parent
    for ancestor in [here.parent, here.parent.parent, here.parent.parent.parent]:
        candidate = ancestor / "rules.yaml"
        if candidate.is_file():
            return str(candidate)
    return None


def _load_taint_rules() -> Tuple[
    Dict[str, Tuple[TaintType, str]],      # sources
    Dict[str, Tuple[str, str]],             # sinks
    Dict[str, str],                         # sanitizers  (name → kind)
    Dict[str, Set[str]],                    # safe_receivers
]:
    """
    Load taint_sources / taint_sinks / sanitizers / safe_receivers from
    rules.yaml.  Falls back to empty dicts if the file is missing or
    malformed — the hardcoded defaults below will be used as-is.
    """
    sources: Dict[str, Tuple[TaintType, str]] = {}
    sinks: Dict[str, Tuple[str, str]] = {}
    sanitizers: Dict[str, str] = {}
    safe_receivers: Dict[str, Set[str]] = {}

    path = _find_rules_yaml()
    if not path:
        logger.debug("rules.yaml not found — using hardcoded taint defaults")
        return sources, sinks, sanitizers, safe_receivers

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except Exception as exc:
        logger.warning("Failed to parse rules.yaml (%s) — using defaults", exc)
        return sources, sinks, sanitizers, safe_receivers

    # ── sources ────────────────────────────────────────────────
    for name, config in (data.get("taint_sources") or {}).items():
        ttype = _TAINT_TYPE_MAP.get(config.get("type", ""), TaintType.UNKNOWN)
        desc = config.get("desc", "")
        sources[name] = (ttype, desc)

    # ── sinks ──────────────────────────────────────────────────
    for name, config in (data.get("taint_sinks") or {}).items():
        cat = config.get("category", "unknown")
        desc = config.get("desc", "")
        sinks[name] = (cat, desc)

    # ── sanitizers ─────────────────────────────────────────────
    for name, config in (data.get("sanitizers") or {}).items():
        sanitizers[name] = config.get("kind", "function")

    # ── safe_receivers ─────────────────────────────────────────
    for method, receivers in (data.get("safe_receivers") or {}).items():
        safe_receivers[method] = set(receivers) if receivers else set()

    logger.debug(
        "Loaded taint rules from %s: %d sources, %d sinks, %d sanitizers, %d safe_receiver methods",
        path, len(sources), len(sinks), len(sanitizers), len(safe_receivers),
    )
    return sources, sinks, sanitizers, safe_receivers


# Load once at module import time
_yaml_sources, _yaml_sinks, _yaml_sanitizers, _yaml_safe_receivers = _load_taint_rules()


# Taint source patterns (member expressions)
# Prefer rules.yaml values; fall back to hardcoded defaults if YAML is empty
TAINT_SOURCES: Dict[str, Tuple[TaintType, str]] = _yaml_sources or {
    # URL-based sources
    "location.hash": (TaintType.URL, "URL hash fragment"),
    "location.search": (TaintType.URL, "URL query string"),
    "location.href": (TaintType.URL, "Full URL"),
    "location.pathname": (TaintType.URL, "URL pathname"),
    "document.URL": (TaintType.URL, "Document URL"),
    "document.documentURI": (TaintType.URL, "Document URI"),
    "document.referrer": (TaintType.URL, "Referrer URL"),
    "window.name": (TaintType.URL, "Window name"),
    
    # Storage sources
    "localStorage.getItem": (TaintType.STORAGE, "Local storage"),
    "sessionStorage.getItem": (TaintType.STORAGE, "Session storage"),
    "document.cookie": (TaintType.STORAGE, "Cookie data"),
    
    # DOM sources
    "document.getElementById": (TaintType.DOM, "DOM element"),
    "document.querySelector": (TaintType.DOM, "DOM element"),
    "document.querySelectorAll": (TaintType.DOM, "DOM elements"),
    "element.innerHTML": (TaintType.DOM, "Element HTML"),
    "element.innerText": (TaintType.DOM, "Element text"),
    "element.value": (TaintType.DOM, "Input value"),
    
    # Message sources
    "event.data": (TaintType.POSTMESSAGE, "PostMessage data"),
    "e.data": (TaintType.POSTMESSAGE, "PostMessage data"),
    
    # ============================================================
    # REACT FRAMEWORK SOURCES
    # ============================================================
    
    # React Router hooks (v6+) - URL-controlled input
    "useParams": (TaintType.URL, "React Router useParams hook - URL path params"),
    "useSearchParams": (TaintType.URL, "React Router useSearchParams hook - query string"),
    "useLocation": (TaintType.URL, "React Router useLocation hook - URL location object"),
    "useNavigate": (TaintType.URL, "React Router useNavigate hook"),
    "useMatch": (TaintType.URL, "React Router useMatch hook - route match"),
    
    # React Router v5 legacy
    "match.params": (TaintType.URL, "React Router v5 match.params"),
    "history.location": (TaintType.URL, "React Router history.location"),
    "location.state": (TaintType.URL, "React Router location state"),
    
    # React component props (user-controllable input)
    "props.": (TaintType.USER_INPUT, "React functional component props"),
    "this.props.": (TaintType.USER_INPUT, "React class component props"),
    "props.children": (TaintType.USER_INPUT, "React children prop"),
    "props.dangerouslySetInnerHTML": (TaintType.USER_INPUT, "React dangerous prop"),
    
    # Next.js sources
    "useRouter": (TaintType.URL, "Next.js useRouter hook - URL params"),
    "router.query": (TaintType.URL, "Next.js router query params"),
    "router.asPath": (TaintType.URL, "Next.js router path"),
    
    # Zip Slip Sources (Archive Entry Paths)
    "entry.path": (TaintType.ZIP_ENTRY, "Archive entry path"),
    "entry.fileName": (TaintType.ZIP_ENTRY, "Archive entry file name"),
    "zipEntry.name": (TaintType.ZIP_ENTRY, "Archive entry name"),
    "zipEntry.path": (TaintType.ZIP_ENTRY, "Archive entry path"),
    "obj.name": (TaintType.ZIP_ENTRY, "Generic entry name (context sensitive)"),
    "getServerSideProps": (TaintType.USER_INPUT, "Next.js server props"),
    "getStaticProps": (TaintType.USER_INPUT, "Next.js static props"),
    
    # React Query / data fetching
    "useQuery": (TaintType.USER_INPUT, "React Query data hook"),
    "useMutation": (TaintType.USER_INPUT, "React Query mutation hook"),
    
    # Vue sources
    "$route.params": (TaintType.URL, "Vue Router URL params"),
    "$route.query": (TaintType.URL, "Vue Router query params"),
    "this.$route": (TaintType.URL, "Vue Router object"),
    "route.params": (TaintType.URL, "Vue 3 Router params"),
    "route.query": (TaintType.URL, "Vue 3 Router query"),
    
    # Angular sources
    "ActivatedRoute": (TaintType.URL, "Angular route params"),
    "queryParams": (TaintType.URL, "Angular query params"),
    "paramMap.get": (TaintType.URL, "Angular param map"),
    "snapshot.params": (TaintType.URL, "Angular route snapshot params"),
    
    # Server-Side Inputs (Node.js/Express)
    "req.body": (TaintType.USER_INPUT, "Express request body"),
    "req.query": (TaintType.USER_INPUT, "Express query params"),
    "req.params": (TaintType.USER_INPUT, "Express route params"),
    "req.headers": (TaintType.USER_INPUT, "Express headers"),
    "request.body": (TaintType.USER_INPUT, "Request body"),
    "request.query": (TaintType.USER_INPUT, "Request query params"),
    "request.params": (TaintType.USER_INPUT, "Request route params"),
    "ctx.request.body": (TaintType.USER_INPUT, "Koa request body"),
    "ctx.query": (TaintType.USER_INPUT, "Koa query params"),
    "ctx.params": (TaintType.USER_INPUT, "Koa route params"),
    "event.body": (TaintType.USER_INPUT, "AWS Lambda body"),
    "event.queryStringParameters": (TaintType.USER_INPUT, "AWS Lambda query params"),
    "process.argv": (TaintType.USER_INPUT, "Command line arguments"),
    "process.env": (TaintType.USER_INPUT, "Environment variables"),
    
    # ============================================================
    # TAINT PROPAGATORS - Methods that return tainted values
    # ============================================================
    
    # URLSearchParams - CRITICAL for XSS detection
    "URLSearchParams.get": (TaintType.URL, "URLSearchParams.get() - returns query param value"),
    "params.get": (TaintType.URL, "URLSearchParams instance .get() method"),
    "searchParams.get": (TaintType.URL, "URLSearchParams instance .get() method"),
    
    # String manipulation methods that preserve taint
    ".substring": (TaintType.URL, "String.substring() - preserves taint"),
    ".slice": (TaintType.URL, "String.slice() - preserves taint"),
    ".split": (TaintType.URL, "String.split() - preserves taint"),
    ".substr": (TaintType.URL, "String.substr() - preserves taint"),
    ".trim": (TaintType.URL, "String.trim() - preserves taint"),
    ".toLowerCase": (TaintType.URL, "String.toLowerCase() - preserves taint"),
    ".toUpperCase": (TaintType.URL, "String.toUpperCase() - preserves taint"),
    
    # PHASE 1 ADDITIONS: Additional taint propagators
    ".join": (TaintType.URL, "Array.join() - preserves taint"),
    ".concat": (TaintType.URL, "String/Array.concat() - preserves taint"),
    "Object.values": (TaintType.URL, "Object.values() - preserves taint"),
    "Object.keys": (TaintType.URL, "Object.keys() - preserves taint"),
    "JSON.stringify": (TaintType.URL, "JSON.stringify() - preserves taint"),
    ".toString": (TaintType.URL, "toString() - preserves taint"),
    ".valueOf": (TaintType.URL, "valueOf() - preserves taint"),
    "decodeURIComponent": (TaintType.URL, "decodeURIComponent() - preserves taint"),
    "decodeURI": (TaintType.URL, "decodeURI() - preserves taint"),
}

# Dangerous sinks
# Prefer rules.yaml values; fall back to hardcoded defaults if YAML is empty
TAINT_SINKS: Dict[str, Tuple[str, str]] = _yaml_sinks or {
    # XSS sinks - Core DOM manipulation
    "innerHTML": ("xss", "Direct HTML injection"),
    "outerHTML": ("xss", "Direct HTML injection"),
    "document.write": ("xss", "Document write"),
    "document.writeln": ("xss", "Document writeln"),
    "insertAdjacentHTML": ("xss", "Adjacent HTML injection"),
    
    # PHASE 1 ADDITIONS: Missing DOM XSS Sinks
    "setAttribute": ("xss", "setAttribute - can inject javascript: URIs in href/src/action"),
    "srcdoc": ("xss", "iframe srcdoc attribute injection"),
    "execScript": ("xss", "IE legacy execScript - code execution"),
    "document.domain": ("xss", "document.domain manipulation - SOP bypass"),
    
    # Eval sinks
    "eval": ("eval", "Code execution via eval"),
    "Function": ("eval", "Code execution via Function constructor"),
    "setTimeout": ("eval", "Potential code execution"),
    "setInterval": ("eval", "Potential code execution"),
    
    # Redirect sinks
    "location.href": ("redirect", "Open redirect"),
    "location.assign": ("redirect", "Open redirect"),
    "location.replace": ("redirect", "Open redirect"),
    "window.open": ("redirect", "Open redirect"),
    
    
    # jQuery sinks
    "$.html": ("xss", "jQuery HTML injection"),
    "jQuery.html": ("xss", "jQuery HTML injection"),
    ".html": ("xss", "jQuery HTML injection"),
    "$.append": ("xss", "jQuery append injection"),
    "jQuery.append": ("xss", "jQuery append injection"),
    ".append": ("xss", "jQuery append injection"),
    "$": ("xss", "jQuery constructor with HTML"),
    "jQuery": ("xss", "jQuery constructor with HTML"),
    
    # ============================================================
    # REACT FRAMEWORK SINKS
    # ============================================================
    
    # React XSS sinks
    "dangerouslySetInnerHTML": ("xss", "React dangerouslySetInnerHTML - CRITICAL XSS vector"),
    "__html": ("xss", "React dangerouslySetInnerHTML value object"),
    
    # JSX javascript: URI sinks (in href, src attributes)
    "href=\"javascript:": ("xss", "JSX javascript: URI in href attribute"),
    "href='javascript:": ("xss", "JSX javascript: URI in href attribute"),
    "href={`javascript:": ("xss", "JSX javascript: template literal in href"),
    "src=\"javascript:": ("xss", "JSX javascript: URI in src attribute"),
    "src='javascript:": ("xss", "JSX javascript: URI in src attribute"),
    "src={`javascript:": ("xss", "JSX javascript: template literal in src"),
    
    # jQuery Sinks
    "$.append": ("xss", "jQuery .append()"),
    "jQuery.append": ("xss", "jQuery .append()"),
    "$.prepend": ("xss", "jQuery .prepend()"),
    "jQuery.prepend": ("xss", "jQuery .prepend()"),
    "$.html": ("xss", "jQuery .html()"),
    "jQuery.html": ("xss", "jQuery .html()"),
    "$.wrap": ("xss", "jQuery .wrap()"),
    "jQuery.wrap": ("xss", "jQuery .wrap()"),
    "$.replaceWith": ("xss", "jQuery .replaceWith()"),
    "jQuery.replaceWith": ("xss", "jQuery .replaceWith()"),
    "$": ("xss", "jQuery global selector $() - potential XSS"),
    "jQuery": ("xss", "jQuery global selector - potential XSS"),
    
    # DOM Sinks (Assignments)
    "script.src": ("xss", "Script Source Assignment - Potential Gadget/XSS"),
    "script.text": ("xss", "Script Text Assignment"),
    "script.textContent": ("xss", "Script Content Assignment"),
    "script.innerHTML": ("xss", "Script HTML Assignment"),
    
    # React ref manipulation (DOM access bypassing React)
    "ref.current.innerHTML": ("xss", "React ref DOM manipulation - innerHTML"),
    "ref.current.outerHTML": ("xss", "React ref DOM manipulation - outerHTML"),
    "createRef": ("dom_manipulation", "React createRef - potential DOM bypass"),
    "useRef": ("dom_manipulation", "React useRef - potential DOM bypass"),
    
    # React Native specific sinks
    "WebView.injectJavaScript": ("xss", "React Native WebView JavaScript injection"),
    "injectedJavaScript": ("xss", "React Native WebView injected script"),
    
    # Vue sinks
    "v-html": ("xss", "Vue v-html directive (raw HTML)"),
    "Vue.compile": ("template_injection", "Vue template compilation"),
    
    # Angular sinks (bypassSecurityTrust* are INTENTIONAL bypasses - always flag!)
    "[innerHTML]": ("xss", "Angular innerHTML binding"),
    "bypassSecurityTrustHtml": ("sanitizer_bypass", "Angular HTML sanitizer bypass - CRITICAL"),
    "bypassSecurityTrustScript": ("sanitizer_bypass", "Angular script sanitizer bypass - CRITICAL"),
    "bypassSecurityTrustUrl": ("sanitizer_bypass", "Angular URL sanitizer bypass"),
    "bypassSecurityTrustResourceUrl": ("sanitizer_bypass", "Angular resource URL bypass"),
    "bypassSecurityTrustStyle": ("sanitizer_bypass", "Angular style sanitizer bypass"),
    "nativeElement.innerHTML": ("xss", "Angular nativeElement bypass"),
    
    # ============================================================
    # SERVER-SIDE SINKS (Targeting Phase 1 & 2)
    # ============================================================
    
    # Command Injection
    "child_process.exec": ("command_injection", "Command Injection via child_process.exec"),
    "child_process.execSync": ("command_injection", "Command Injection via child_process.execSync"),
    "child_process.spawn": ("command_injection", "Command Injection via child_process.spawn"),
    "child_process.spawnSync": ("command_injection", "Command Injection via child_process.spawnSync"),
    "child_process.execFile": ("command_injection", "Command Injection via child_process.execFile"),
    "exec": ("command_injection", "Command Injection via exec"),
    "execSync": ("command_injection", "Command Injection via execSync"),
    "spawn": ("command_injection", "Command Injection via spawn"),
    "spawnSync": ("command_injection", "Command Injection via spawnSync"),
    
    # Direct Code Execution (SSJI)
    "eval": ("code_execution", "Code Execution via eval"),
    "Function": ("code_execution", "Code Execution via Function constructor"),
    "setTimeout": ("code_execution", "Code Execution via setTimeout (string arg)"),
    "setInterval": ("code_execution", "Code Execution via setInterval (string arg)"),
    "vm.runInContext": ("code_execution", "Code Execution via vm.runInContext"),
    "vm.runInNewContext": ("code_execution", "Code Execution via vm.runInNewContext"),
    "vm.runInThisContext": ("code_execution", "Code Execution via vm.runInThisContext"),
    "vm.compileFunction": ("code_execution", "Code Execution via vm.compileFunction"),
    
    # Template Injection (SSTI)
    "ejs.render": ("template_injection", "EJS Template Injection"),
    "pug.render": ("template_injection", "Pug Template Injection"),
    "pug.renderFile": ("template_injection", "Pug Template Injection"),
    "jade.render": ("template_injection", "Jade Template Injection"),
    "jade.renderFile": ("template_injection", "Jade Template Injection"),
    "handlebars.compile": ("template_injection", "Handlebars Template Injection"),
    "nunjucks.renderString": ("template_injection", "Nunjucks Template Injection"),
    "mustache.render": ("template_injection", "Mustache Template Injection"),
    "lodash.template": ("template_injection", "Lodash Template Injection"),
    "_.template": ("template_injection", "Lodash Template Injection"),
    "doT.template": ("template_injection", "doT Template Injection"),
    
    # Dynamic Module Loading
    "require": ("module_loading", "Dynamic require - Potential RCE/File Read"),
    "import": ("module_loading", "Dynamic import - Potential RCE/File Read"),
    "require.resolve": ("module_loading", "Dynamic require.resolve"),
    
    # Path Traversal
    "fs.readFile": ("path_traversal", "Path Traversal via fs.readFile"),
    "fs.readFileSync": ("path_traversal", "Path Traversal via fs.readFileSync"),
    "fs.createReadStream": ("path_traversal", "Path Traversal via fs.createReadStream"),
    "fs.writeFile": ("path_traversal", "File Write"),
    "fs.writeFileSync": ("path_traversal", "File Write"),
    "fs.createWriteStream": ("path_traversal", "File Write"),
    "fs.promises.readFile": ("path_traversal", "Path Traversal via fs.promises.readFile"),
    "res.sendFile": ("path_traversal", "Path Traversal via res.sendFile"),
    "res.download": ("path_traversal", "Path Traversal via res.download"),
    
    # SQL Injection
    "query": ("sql_injection", "Potential SQL Injection via query()"),
    "execute": ("sql_injection", "Potential SQL Injection via execute()"),
    "sequelize.query": ("sql_injection", "Potential SQL Injection via sequelize.query"),
    "pool.query": ("sql_injection", "Potential SQL Injection via pool.query"),
    "client.query": ("sql_injection", "Potential SQL Injection via client.query"),
    
    # NoSQL Injection (MongoDB/Mongoose)
    "find": ("nosql_injection", "Potential NoSQL Injection via find()"),
    "findOne": ("nosql_injection", "Potential NoSQL Injection via findOne()"),
    "findById": ("nosql_injection", "Potential NoSQL Injection via findById()"),
    "update": ("nosql_injection", "Potential NoSQL Injection via update()"),
    "updateOne": ("nosql_injection", "Potential NoSQL Injection via updateOne()"),
    "updateMany": ("nosql_injection", "Potential NoSQL Injection via updateMany()"),
    "delete": ("nosql_injection", "Potential NoSQL Injection via delete()"),
    "deleteOne": ("nosql_injection", "Potential NoSQL Injection via deleteOne()"),
    "deleteMany": ("nosql_injection", "Potential NoSQL Injection via deleteMany()"),
    "findOneAndDelete": ("nosql_injection", "Potential NoSQL Injection via findOneAndDelete()"),
    "findOneAndUpdate": ("nosql_injection", "Potential NoSQL Injection via findOneAndUpdate()"),
    "aggregate": ("nosql_injection", "Potential NoSQL Injection via aggregate()"),
    "replaceOne": ("nosql_injection", "Potential NoSQL Injection via replaceOne()"),
    
    # HTTP Header Injection
    "res.setHeader": ("header_injection", "HTTP Header Injection"),
    "res.writeHead": ("header_injection", "HTTP Header Injection"),

    # Client-Side Request Forgery / SSRF (Universal)
    "fetch": ("ssrf", "Potential SSRF/XSS via fetch()"),
    "axios.get": ("ssrf", "Potential SSRF via axios.get()"),
    "axios.post": ("ssrf", "Potential SSRF via axios.post()"),
    "axios.request": ("ssrf", "Potential SSRF via axios.request()"),
    "axios": ("ssrf", "Potential SSRF via axios()"),
    "http.get": ("ssrf", "Potential SSRF via http.get()"),
    "http.request": ("ssrf", "Potential SSRF via http.request()"),
    "https.get": ("ssrf", "Potential SSRF via https.get()"),
    "https.request": ("ssrf", "Potential SSRF via https.request()"),
    "request": ("ssrf", "Potential SSRF via request()"),
    "XMLHttpRequest.open": ("ssrf", "Potential SSRF via XHR.open()"),
    
    # Deserialization / XXE
    "serialize.unserialize": ("deserialization", "Insecure Deserialization via node-serialize"),
    "libxml.parseXml": ("xxe", "XXE via libxmljs"),
    "libxmljs.parseXml": ("xxe", "XXE via libxmljs"),
    
    # PHASE 3 ADDITIONS: Enhanced XXE Detection
    "xml2js.parseString": ("xxe", "XXE via xml2js - check for external entity processing"),
    "DOMParser.parseFromString": ("xxe", "XXE via DOMParser - XML parsing"),
    "xmldom.parseFromString": ("xxe", "XXE via xmldom"),
    "sax.parser": ("xxe", "XXE via sax parser"),
    "expat.Parser": ("xxe", "XXE via expat parser"),
    
    # Advanced Injection (EJS, LDAP, XPath, VM2)
    "ejs.render": ("template_injection", "EJS Template Injection"),
    "ejs.compile": ("template_injection", "EJS Template Injection"),
    "ldap.search": ("ldap_injection", "LDAP Injection"),
    "xpath.select": ("xpath_injection", "XPath Injection"),
    "NodeVM": ("sandbox_escape", "VM2 Sandbox Escape"),
    "VM": ("sandbox_escape", "VM2 Sandbox Escape"),
    
    # Svelte sinks
    "@html": ("xss", "Svelte @html directive (raw HTML)"),
}

# ============================================================
# SAFE RECEIVERS - Methods that are SAFE on certain objects
# ============================================================
# Maps method_name -> set of safe receiver types/patterns
# If the receiver matches, the sink should NOT be flagged

SAFE_RECEIVERS: Dict[str, Set[str]] = _yaml_safe_receivers or {
    # .append() is safe on FormData, URLSearchParams, Array, Headers
    "append": {
        'FormData', 'formData', 'fd', 'form', 'data',
        'URLSearchParams', 'searchParams', 'urlParams', 'params',
        'Headers', 'headers', 'myHeaders', 'requestHeaders',
        'Array', 'array', 'arr', 'list', 'items', 'results', 'children',
    },
    # .set() is safe on FormData, URLSearchParams, Map, Headers
    "set": {
        'FormData', 'formData', 'fd',
        'URLSearchParams', 'searchParams',
        'Map', 'map', 'cache', 'store',
        'Headers', 'headers',
    },
    # .get() is safe on FormData, URLSearchParams, Map, Headers
    "get": {
        'FormData', 'formData', 'fd',
        'URLSearchParams', 'searchParams',
        'Map', 'map', 'cache', 'store',
        'Headers', 'headers',
    },
    # .delete() is safe on these types
    "delete": {
        'FormData', 'formData', 'URLSearchParams', 'searchParams',
        'Map', 'map', 'Set', 'set', 'Headers', 'headers',
    },
    # .has() is safe on these types
    "has": {
        'FormData', 'formData', 'URLSearchParams', 'searchParams',
        'Map', 'map', 'Set', 'set', 'Headers', 'headers',
    },
    # .push() is safe on Array-like receivers
    "push": {
        'Array', 'array', 'arr', 'list', 'items', 'results',
        'stack', 'queue', 'children', 'elements', 'nodes',
        'errors', 'warnings', 'messages', 'logs', 'entries',
    },
    # .pop() is safe on Array-like receivers
    "pop": {'Array', 'array', 'arr', 'list', 'stack'},
    # .add() is safe on Set
    "add": {'Set', 'set', 'seen', 'visited', 'unique'},
    # .prepend() is safe on non-DOM receivers
    "prepend": {
        'FormData', 'formData', 'Array', 'array',
    },
    # .html() - jQuery method, safe when called without args (getter)
    "html": set(),  # Always requires context check
}

# Known sanitizers - with proper function signatures for wrapping detection
SANITIZERS: Dict[str, str] = _yaml_sanitizers or {
    "DOMPurify.sanitize": "function",  # DOMPurify.sanitize(input)
    "DOMPurify": "namespace",           # Namespace only - must check for .sanitize call
    "sanitize": "function",
    "sanitizeHTML": "function",
    "escapeHtml": "function",
    "escapeHTML": "function",
    "htmlEscape": "function",
    "encodeURIComponent": "function",
    "encodeURI": "function",
    "validator.escape": "function",
    "xss": "function",
    "filterXSS": "function",
    "he.encode": "function",
    "_.escape": "function",
    "htmlEntities.encode": "function",
}


@dataclass
class JSXPropTaint:
    """Tracks tainted props passed to JSX components."""
    component_name: str
    prop_name: str
    tainted_value: str
    source: TaintSource
    line: int


class _ScopeAwareVariablesProxy:
    """
    Backward-compatible dict-like proxy that delegates to ScopeStack.

    This allows all existing code that uses self.variables[name] / name in self.variables
    to automatically use scope-aware lookup without changing every line.

    CRITICAL: This is the bridge between old flat-dict code and new scope-aware code.
    """

    def __init__(self, scope_stack: ScopeStack):
        self._scope_stack = scope_stack

    def __setitem__(self, name: str, source: TaintSource) -> None:
        """self.variables[name] = source → declares in current scope."""
        self._scope_stack.declare_variable(name, source)

    def __getitem__(self, name: str) -> TaintSource:
        """self.variables[name] → scope-chain lookup."""
        result = self._scope_stack.get_variable(name)
        if result is None:
            raise KeyError(name)
        return result

    def __contains__(self, name: str) -> bool:
        """name in self.variables → scope-chain lookup."""
        return self._scope_stack.has_variable(name)

    def get(self, name: str, default=None):
        """self.variables.get(name) → scope-chain lookup with default."""
        result = self._scope_stack.get_variable(name)
        return result if result is not None else default

    def __iter__(self):
        """Iterate over all variable names visible from current scope."""
        seen = set()
        scope = self._scope_stack.current_scope
        while scope:
            for name in scope.variables:
                if name not in seen:
                    seen.add(name)
                    yield name
            scope = scope.parent

    def __len__(self):
        """Count all visible variables."""
        return sum(1 for _ in self)

    def items(self):
        """Return all visible (name, source) pairs."""
        seen = set()
        scope = self._scope_stack.current_scope
        while scope:
            for name, source in scope.variables.items():
                if name not in seen:
                    seen.add(name)
                    yield name, source
            scope = scope.parent


class TaintEngine:
    """
    Taint tracking engine for source-to-sink analysis.
    
    Tracks data flow from taint sources (user input) to dangerous sinks
    to detect potential vulnerabilities like DOM XSS.
    
    Enhanced with:
    - Interprocedural analysis (tracks taint through function calls)
    - Proper sanitizer wrapping detection (not just text presence)
    - Scope-aware variable tracking
    - Tree-sitter and esprima backend compatibility
    - React/JSX awareness (prop drilling, dangerouslySetInnerHTML)
    - Framework-specific source/sink detection
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.sources: List[TaintSource] = []
        self.sinks: List[TaintSink] = []
        self.flows: List[TaintFlow] = []

        # CRITICAL FIX - TASK 1: Replace flat variables dict with ScopeStack
        # PROBLEM: Old code treated var 'a' in func A and 'a' in func B as same variable
        # This caused 692 false positives on minified code
        # SOLUTION: Use scope-aware tracking with proper lexical scoping
        self.scope_stack = ScopeStack()  # NEW: Scope-aware variable tracking
        self._variables_proxy = _ScopeAwareVariablesProxy(self.scope_stack)  # Backward compat

        self.source_code: str = ""
        self._ast: Any = None  # Current AST (stored during analyze())
        # Scope tracking for interprocedural analysis
        self.function_scopes: Dict[str, FunctionScope] = {}
        self.call_graph: Dict[str, Set[str]] = {}  # caller -> callees
        self.current_scope: Optional[str] = None
        # React/JSX prop drilling tracking
        self.jsx_prop_taints: List[JSXPropTaint] = []
        self.component_props: Dict[str, Dict[str, TaintSource]] = {}  # Component -> {propName: source}

        # TASK 3: Track variable origins for heuristic classification
        # Helps distinguish user_input vs internal vs unknown in minified code
        self.variable_origins: Dict[str, str] = {}  # "{scope}:{var}" -> "user_input"|"internal"|"unknown"
        self.confidence_scores: Dict[str, float] = {}  # Store confidence for each variable

        # TASK 2: False positive filter for webpack/minified code
        self._fp_filter = None  # Lazy init
        self._is_minified = False
        self._is_webpack = False

        # PHASE 2: Type inference engine for method disambiguation
        self._type_engine = None  # Lazy init
        try:
            from jsanalyzer.analysis.type_inference import TypeInferenceEngine
            self._type_engine = TypeInferenceEngine()
        except ImportError:
            pass  # Type inference is optional

    @property
    def variables(self) -> '_ScopeAwareVariablesProxy':
        """
        Backward-compatible property: self.variables[x] now delegates to scope_stack.

        All existing code that does:
           self.variables[name] = source
           if name in self.variables:
           source = self.variables[name]

        Now automatically uses scope-aware lookup instead of flat dict.
        This single change fixes hundreds of false positives on minified code.
        """
        return self._variables_proxy

    @variables.setter
    def variables(self, value):
        """Handle self.variables = {} (reset) in analyze()."""
        if isinstance(value, dict) and len(value) == 0:
            self.scope_stack.reset()
            self._variables_proxy = _ScopeAwareVariablesProxy(self.scope_stack)
        else:
            self._variables_proxy = _ScopeAwareVariablesProxy(self.scope_stack)
    
    # =========================================================================
    # Helper methods for tree-sitter and esprima compatibility
    # =========================================================================
    
    def _get_node_field(self, node: Any, field_name: str) -> Optional[Any]:
        """
        Get a field from a node, handling both tree-sitter and esprima styles.
        
        Tree-sitter uses child_by_field_name(), esprima uses direct attributes.
        """
        # If it's an ASTNode wrapper, unwrap it for field access
        raw_node = node.node if isinstance(node, ASTNode) else node
        
        # Esprima style first (direct attribute access - more reliable)
        if hasattr(raw_node, field_name):
            val = getattr(raw_node, field_name)
            if val is not None:
                return val
        
        # Tree-sitter style (child_by_field_name method - check it's callable)
        child_by_field = getattr(raw_node, 'child_by_field_name', None)
        if callable(child_by_field):
            child = child_by_field(field_name)
            if child:
                return child
        
        return None
    
    def _get_node_children(self, node: Any, field_name: str = None) -> List[Any]:
        """
        Get children from a node, optionally filtered by field name.
        
        For tree-sitter, uses .children. For esprima, uses direct attribute.
        """
        raw_node = node.node if isinstance(node, ASTNode) else node
        
        if field_name:
            # Try to get a specific named child list
            field_val = self._get_node_field(node, field_name)
            if field_val:
                if isinstance(field_val, list):
                    return field_val
                return [field_val]
            return []
        
        # Get all children
        if hasattr(raw_node, 'children'):
            return list(raw_node.children)
        
        return []
    
    def _has_node_field(self, node: Any, field_name: str) -> bool:
        """Check if a node has a specific field."""
        return self._get_node_field(node, field_name) is not None

    # =========================================================================
    # TASK 1: Scope-aware variable tracking methods
    # =========================================================================

    def declare_variable(self, name: str, source: TaintSource, origin: str = "unknown") -> None:
        """
        Declare a variable in the current scope.

        Args:
            name: Variable name
            source: Taint source
            origin: "user_input", "internal", or "unknown"
        """
        self.scope_stack.declare_variable(name, source)
        scope_id = self.scope_stack.current_scope.id
        self.variable_origins[f"{scope_id}:{name}"] = origin

    def get_variable(self, name: str) -> Optional[TaintSource]:
        """
        Get a variable from current scope or parent scopes.

        This implements proper lexical scoping (JavaScript scope chain).
        Critical for fixing false positives - var 'a' in func A != 'a' in func B
        """
        return self.scope_stack.get_variable(name)

    def has_variable(self, name: str) -> bool:
        """Check if variable exists in current scope chain."""
        return self.scope_stack.has_variable(name)

    def enter_function_scope(self, func_name: str = "anonymous") -> Scope:
        """Enter a new function scope."""
        return self.scope_stack.push_scope(scope_type="function")

    def exit_function_scope(self) -> Optional[Scope]:
        """Exit the current function scope."""
        return self.scope_stack.pop_scope()

    def get_variable_origin(self, name: str) -> str:
        """Get the origin classification of a variable (user_input, internal, unknown)."""
        scope_id = self.scope_stack.current_scope.id
        return self.variable_origins.get(f"{scope_id}:{name}", "unknown")

    def _should_skip_sink(self, sink_name: str, var_name: str) -> bool:
        """
        PHASE 2: Skip sinks where type inference proves it's a false positive.

        Examples:
        - Array.find() is NOT NoSQL injection (it's Array.prototype.find)
        - String.query() is NOT SQL injection
        - Element.closest() is NOT a dangerous method

        Returns:
            True if type inference proves this is a safe operation
        """
        if not self._type_engine:
            return False

        try:
            from jsanalyzer.analysis.type_inference import JSType
        except ImportError:
            return False

        var_type = self._type_engine.get_type(var_name)
        if var_type == JSType.UNKNOWN:
            return False  # Unknown type = assume dangerous (safe default)

        # Array methods are NOT NoSQL injection
        nosql_method_names = {
            "find", "findOne", "findById", "update", "updateOne",
            "updateMany", "delete", "deleteOne", "deleteMany",
            "aggregate", "findOneAndUpdate", "findOneAndDelete",
            "replaceOne", "insertOne", "insertMany",
        }
        if sink_name in nosql_method_names and var_type == JSType.ARRAY:
            return True  # Skip - it's Array.find(), not MongoDB.find()

        # String methods are NOT SQL injection
        if sink_name in ("query", "execute") and var_type == JSType.STRING:
            return True

        # Use the type engine's general safety check
        if self._type_engine.is_safe_method_call(var_name, sink_name):
            return True

        return False

    def analyze(self, ast: Any, source_code: str = "") -> List[TaintFlow]:
        """
        Analyze JavaScript code for taint flows.

        Args:
            ast: Parsed AST
            source_code: Original source code for context

        Returns:
            List of detected taint flows
        """
        self.sources = []
        self.sinks = []
        self.flows = []
        # TASK 1 FIX: Reset scope stack instead of flat variables dict
        self.scope_stack.reset()  # NEW: Scope-aware cleanup
        self.variable_origins = {}  # TASK 3: Reset variable origins
        self.function_scopes = {}
        self.call_graph = {}
        self.source_code = source_code
        self._ast = ast  # Store AST reference for sanitizer/sink analysis
        # PHASE 2: Reset type inference engine
        if self._type_engine:
            self._type_engine.reset()
        self.jsx_prop_taints = []
        self.component_props = {}
        
        if not ast:
            logger.warning("No AST provided for taint analysis")
            return []
        
        # Phase 0: Extract function scopes for interprocedural analysis
        self._extract_function_scopes(ast)
        logger.debug(f"Found {len(self.function_scopes)} function scopes")
        
        # Phase 1: Find all sources
        self._find_sources(ast)
        logger.debug(f"Found {len(self.sources)} taint sources")
        
        # Phase 2: Track variable assignments (taint propagation)
        self._track_assignments(ast)
        
        # Phase 2.5: Build call graph and propagate taint through function calls
        self._build_call_graph(ast)
        self._propagate_interprocedural_taint(ast)
        
        # Phase 2.6: Track JSX prop drilling (React-specific)
        self._track_jsx_props(ast)
        logger.debug(f"Found {len(self.jsx_prop_taints)} tainted JSX props")
        
        # Phase 3: Find all sinks
        self._find_sinks(ast)
        logger.debug(f"Found {len(self.sinks)} potential sinks")
        
        # Phase 4: Connect sources to sinks
        self._find_flows(ast)
        logger.debug(f"Found {len(self.flows)} taint flows")
        
        return self.flows
    
    def _extract_function_scopes(self, ast: Any) -> None:
        """Extract function declarations and their parameter lists."""
        for node in self.parser.walk(ast):
            if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'):
                func_name = self._get_function_name(node)
                if func_name:
                    params = self._get_function_params(node)
                    self.function_scopes[func_name] = FunctionScope(
                        name=func_name,
                        params=params,
                        node=node
                    )
    
    def _get_function_name(self, node: ASTNode) -> Optional[str]:
        """Get function name from declaration or expression."""
        # Try tree-sitter 'name' field first, then esprima 'id' field
        name_field = self._get_node_field(node, 'name') or self._get_node_field(node, 'id')
        if name_field:
            return self.parser.get_identifier_name(name_field)
        # For anonymous functions assigned to variables, we'd need parent context
        # This is handled during assignment tracking
        return None
    
    def _get_function_params(self, node: ASTNode) -> List[str]:
        """Extract parameter names from function."""
        params = []
        # Tree-sitter uses 'parameters', esprima uses 'params'
        params_field = self._get_node_field(node, 'parameters') or self._get_node_field(node, 'params')
        if params_field:
            # Handle list of params or a parameters node with children
            param_list = params_field if isinstance(params_field, list) else getattr(params_field, 'children', [params_field])
            for param in param_list:
                param_name = self.parser.get_identifier_name(param)
                if param_name:
                    params.append(param_name)
                else:
                    # Default parameter: param = default (tree-sitter uses 'left')
                    left = self._get_node_field(param, 'left')
                    if left:
                        left_name = self.parser.get_identifier_name(left)
                        if left_name:
                            params.append(left_name)
        return params
    
    def _build_call_graph(self, ast: Any) -> None:
        """Build a call graph to track which functions call which."""
        current_function = None
        for node in self.parser.walk(ast):
            # Track current function context
            if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'):
                func_name = self._get_function_name(node)
                if func_name:
                    current_function = func_name
                    if func_name not in self.call_graph:
                        self.call_graph[func_name] = set()
            
            # Track function calls
            elif node.type == 'CallExpression' and current_function:
                callee = self.parser.get_callee_name(node)
                if callee:
                    self.call_graph[current_function].add(callee)
    
    def _propagate_interprocedural_taint(self, ast: Any) -> None:
        """Propagate taint through function calls."""
        # Find function calls where tainted values are passed as arguments
        for node in self.parser.walk(ast):
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee and callee in self.function_scopes:
                    scope = self.function_scopes[callee]
                    # Tree-sitter uses 'arguments', get children if it's a node
                    args_field = self._get_node_field(node, 'arguments')
                    args = args_field if isinstance(args_field, list) else self._get_node_children(args_field) if args_field else []
                    
                    for idx, arg in enumerate(args):
                        arg_name = self.parser.get_identifier_name(arg)
                        if arg_name and (arg_name in self.variables or arg_name in TAINT_SOURCES):
                            # Mark this parameter index as tainted
                            scope.tainted_params.add(idx)
                            # Also track the parameter name as tainted
                            if idx < len(scope.params):
                                param_name = scope.params[idx]
                                if arg_name in self.variables:
                                    self.variables[param_name] = self.variables[arg_name]
                                elif arg_name in TAINT_SOURCES:
                                    taint_type, desc = TAINT_SOURCES[arg_name]
                                    self.variables[param_name] = TaintSource(
                                        name=arg_name,
                                        taint_type=taint_type,
                                        node=node,
                                        line=node.line,
                                        description=f"Tainted via function parameter"
                                    )
    
    def _find_sources(self, ast: Any) -> None:
        """Identify taint sources in the AST."""
        for node in self.parser.walk(ast):
            # Check member expressions
            if node.type == 'MemberExpression':
                name = self.parser.get_identifier_name(node.node)
                if name and name in TAINT_SOURCES:
                    taint_type, desc = TAINT_SOURCES[name]
                    self.sources.append(TaintSource(
                        name=name,
                        taint_type=taint_type,
                        node=node,
                        line=node.line,
                        description=desc
                    ))
            
            # Check call expressions for source functions
            elif node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee and callee in TAINT_SOURCES:
                    taint_type, desc = TAINT_SOURCES[callee]
                    self.sources.append(TaintSource(
                        name=callee,
                        taint_type=taint_type,
                        node=node,
                        line=node.line,
                        description=desc
                    ))
    
    def _track_assignments(self, ast: Any) -> None:
        """
        Track tainted variable assignments with SCOPE AWARENESS.

        TASK 1 FIX: Push new scope when entering a function, pop when leaving.
        This ensures var 'a' in func A doesn't collide with 'a' in func B.

        TASK 3 FIX: Classify variable origins as user_input/internal/unknown.
        """
        # Track which function nodes we've entered (for scope management)
        func_node_types = ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression')
        active_scopes = []  # Stack of (node, scope) pairs

        for node in self.parser.walk(ast):
            # TASK 1: Push scope when entering a function
            if node.type in func_node_types:
                scope = self.scope_stack.push_scope(scope_type="function", line_start=node.line)
                active_scopes.append((node, scope))

                # TASK 3: Mark function parameters as potential user_input
                params = self._get_function_params(node)
                for param in params:
                    origin_key = f"{scope.id}:{param}"
                    self.variable_origins[origin_key] = "user_input"

            # Pop scope when we've moved past a function's range
            while active_scopes:
                func_node, scope = active_scopes[-1]
                func_end = getattr(func_node, 'end_line', getattr(func_node, 'line', 0))
                if node.line > func_end and func_end > 0:
                    self.scope_stack.pop_scope(line_end=func_end)
                    active_scopes.pop()
                else:
                    break

            if node.type == 'VariableDeclarator':
                self._handle_var_declarator(node)
            elif node.type == 'AssignmentExpression':
                self._handle_assignment(node)

        # Pop any remaining scopes
        while active_scopes:
            _, scope = active_scopes.pop()
            self.scope_stack.pop_scope()
    
    def _handle_var_declarator(self, node: ASTNode) -> None:
        """Handle variable declarations with TASK 3 origin tracking."""
        # Tree-sitter uses 'name'/'value', esprima uses 'id'/'init'
        id_field = self._get_node_field(node, 'name') or self._get_node_field(node, 'id')
        init_field = self._get_node_field(node, 'value') or self._get_node_field(node, 'init')

        if not id_field:
            return

        var_name = self.parser.get_identifier_name(id_field)
        if not var_name or not init_field:
            return

        # PHASE 2: Infer type from the initializer expression
        if self._type_engine:
            try:
                init_text = ""
                if hasattr(init_field, 'get_source') and self.source_code:
                    init_text = init_field.get_source(self.source_code)
                elif hasattr(init_field, 'text'):
                    raw = init_field.text
                    init_text = raw.decode('utf-8') if isinstance(raw, bytes) else str(raw)
                if init_text:
                    inferred_type = self._type_engine.infer_from_assignment(var_name, init_text)
                    if inferred_type.value != "unknown":
                        self._type_engine.set_type(var_name, inferred_type)
            except Exception:
                pass  # Type inference is best-effort

        # Check if init is a taint source
        init_name = self.parser.get_identifier_name(init_field)
        if init_name:
            # Direct source assignment
            if init_name in TAINT_SOURCES:
                taint_type, desc = TAINT_SOURCES[init_name]
                self.variables[var_name] = TaintSource(
                    name=init_name,
                    taint_type=taint_type,
                    node=node,
                    line=node.line,
                    description=f"Tainted from {init_name}"
                )
                # TASK 3: Mark as user_input origin
                scope_id = self.scope_stack.current_scope.id
                self.variable_origins[f"{scope_id}:{var_name}"] = "user_input"
            # Propagate from another tainted variable
            elif init_name in self.variables:
                self.variables[var_name] = self.variables[init_name]
                # TASK 3: Propagate origin classification
                scope_id = self.scope_stack.current_scope.id
                parent_origin = self.variable_origins.get(f"{scope_id}:{init_name}", "unknown")
                self.variable_origins[f"{scope_id}:{var_name}"] = parent_origin
            else:
                # TASK 3: This is an internal variable (not from taint source)
                scope_id = self.scope_stack.current_scope.id
                self.variable_origins[f"{scope_id}:{var_name}"] = "internal"
    
    def _handle_assignment(self, node: ASTNode) -> None:
        """Handle assignment expressions."""
        # Tree-sitter uses 'left'/'right' as field names
        left_field = self._get_node_field(node, 'left')
        right_field = self._get_node_field(node, 'right')
        
        if not left_field or not right_field:
            return
        
        var_name = self.parser.get_identifier_name(left_field)
        right_name = self.parser.get_identifier_name(right_field)
        
        if not var_name:
            return
        
        if right_name:
            if right_name in TAINT_SOURCES:
                taint_type, desc = TAINT_SOURCES[right_name]
                self.variables[var_name] = TaintSource(
                    name=right_name,
                    taint_type=taint_type,
                    node=node,
                    line=node.line,
                    description=f"Tainted from {right_name}"
                )
            elif right_name in self.variables:
                self.variables[var_name] = self.variables[right_name]
    
    def _find_sinks(self, ast: Any) -> None:
        """Identify dangerous sinks in the AST."""
        for node in self.parser.walk(ast):
            # Check assignments to dangerous properties
            if node.type == 'AssignmentExpression':
                left = self._get_node_field(node, 'left')
                if not left:
                    continue
                left_name = self.parser.get_identifier_name(left)
                if left_name:
                    # Check if assigning to a sink property
                    for sink_name, (category, desc) in TAINT_SINKS.items():
                        if left_name.endswith(sink_name):
                            self.sinks.append(TaintSink(
                                name=sink_name,
                                category=category,
                                node=node,
                                line=node.line,
                                description=desc
                            ))
                            break
            
            # Check call expressions
            elif node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee:
                    for sink_name, (category, desc) in TAINT_SINKS.items():
                        if sink_name in callee:
                            self.sinks.append(TaintSink(
                                name=sink_name,
                                category=category,
                                node=node,
                                line=node.line,
                                description=desc
                            ))
                            break
    
    def _find_flows(self, ast: Any) -> None:
        """Connect taint sources to sinks with proper sanitization validation."""
        for sink in self.sinks:
            # Get the value being assigned/passed to sink
            tainted_vars = self._get_sink_inputs(sink)
            
            for var_name in tainted_vars:
                # PHASE 2: Skip sinks invalidated by type inference
                if self._should_skip_sink(sink.name, var_name):
                    continue

                # Check if variable is tainted
                if var_name in self.variables:
                    source = self.variables[var_name]
                    flow = TaintFlow(
                        source=source,
                        sink=sink,
                        path=[source.node, sink.node]
                    )
                    
                    # Check for sanitizers with proper wrapping validation
                    sanitizers, is_valid, reason = self._check_sanitizers(
                        source.node, sink.node, var_name
                    )
                    flow.sanitizers_found = sanitizers
                    flow.is_sanitized = is_valid  # Only true if properly wrapped
                    flow.sanitization_valid = is_valid
                    flow.sanitization_reason = reason
                    
                    # Calculate confidence
                    flow.confidence = self._calculate_flow_confidence(flow)
                    
                    self.flows.append(flow)
                
                # Check if it's a direct source
                elif var_name in TAINT_SOURCES:
                    taint_type, desc = TAINT_SOURCES[var_name]
                    source = TaintSource(
                        name=var_name,
                        taint_type=taint_type,
                        node=sink.node,
                        line=sink.line,
                        description=desc
                    )
                    flow = TaintFlow(
                        source=source,
                        sink=sink,
                        path=[sink.node]
                    )
                    sanitizers, is_valid, reason = self._check_sanitizers_inline(
                        sink.node, var_name
                    )
                    flow.sanitizers_found = sanitizers
                    flow.is_sanitized = is_valid
                    flow.sanitization_valid = is_valid
                    flow.sanitization_reason = reason
                    flow.confidence = self._calculate_flow_confidence(flow)
                    self.flows.append(flow)
    
    def _get_sink_inputs(self, sink: TaintSink) -> List[str]:
        """Get variable names used as input to a sink."""
        inputs = []
        sink_node = sink.node  # This is an ASTNode
        
        # For assignments (e.g., el.innerHTML = x)
        right_field = self._get_node_field(sink_node, 'right')
        if right_field:
            right_name = self.parser.get_identifier_name(right_field)
            if right_name:
                inputs.append(right_name)
            # Check for member expressions in right side
            right_type = getattr(right_field, 'type', None)
            if right_type in ('member_expression', 'MemberExpression'):
                mem_name = self.parser.get_identifier_name(right_field)
                if mem_name and mem_name not in inputs:
                    inputs.append(mem_name)
        
        # For call expressions (e.g., eval(x))
        args_field = self._get_node_field(sink_node, 'arguments')
        if args_field:
            # args_field could be a list or a node containing children
            args_list = args_field if isinstance(args_field, list) else self._get_node_children(args_field)
            for arg in args_list:
                arg_name = self.parser.get_identifier_name(arg)
                if arg_name:
                    inputs.append(arg_name)
        
        return inputs
    
    def _check_sanitizers(self, source_node: ASTNode, sink_node: ASTNode, tainted_var: str = "") -> Tuple[List[str], bool, str]:
        """
        Check if sanitizers are PROPERLY APPLIED between source and sink.

        Uses AST-based analysis instead of regex:
        1. Walk AST nodes between source and sink lines.
        2. For each CallExpression whose callee matches a known sanitizer,
           inspect whether any argument references the tainted variable.
        3. For assignment expressions, check if the sanitizer result is
           assigned back to the tainted variable.

        Returns:
            Tuple of (sanitizers_found, is_properly_sanitized, reason)
        """
        found: List[str] = []
        is_properly_sanitized = False
        reason = ""

        source_line = source_node.line or 0
        sink_line = sink_node.line or 0
        lo = min(source_line, sink_line)
        hi = max(source_line, sink_line)

        # Walk AST to find sanitizer calls between source and sink
        if self._ast:
            for node in self.parser.walk(self._ast):
                node_line = node.line or 0
                if node_line < lo or node_line > hi:
                    continue

                # Skip comment nodes
                if node.type in ('Comment', 'comment', 'line_comment', 'block_comment'):
                    continue

                if node.type in ('CallExpression', 'call_expression'):
                    callee_name = self.parser.get_callee_name(node)
                    if not callee_name:
                        continue

                    matched_sanitizer = self._match_sanitizer_name(callee_name)
                    if not matched_sanitizer:
                        continue

                    found.append(matched_sanitizer)

                    # Check if tainted_var appears as an argument
                    if tainted_var:
                        if self._call_wraps_variable(node, tainted_var):
                            is_properly_sanitized = True
                            reason = f"{matched_sanitizer} properly wraps {tainted_var}"

                        # Check for assignment: tainted_var = sanitizer(...)
                        parent = node.parent
                        if parent and parent.type in ('AssignmentExpression', 'assignment_expression'):
                            left_text = self._safe_node_text(parent, field='left')
                            if left_text and tainted_var in left_text:
                                is_properly_sanitized = True
                                reason = f"{matched_sanitizer} result assigned back to {tainted_var}"

        # Fallback: text-based check when AST is unavailable or incomplete
        if not found and self.source_code:
            lines = self.source_code.split('\n')
            start = max(0, lo - 1)
            end = min(len(lines), hi)
            code_between = '\n'.join(lines[start:end])
            code_no_comments = self._strip_comments(code_between)

            for sanitizer_name, sanitizer_type in SANITIZERS.items():
                if sanitizer_name in code_no_comments:
                    found.append(sanitizer_name)
                    if tainted_var:
                        # Simple text containment: sanitizer_name(...tainted_var...)
                        san_call = f"{sanitizer_name}("
                        idx = code_no_comments.find(san_call)
                        if idx >= 0:
                            paren_section = code_no_comments[idx + len(san_call):]
                            close = paren_section.find(')')
                            if close >= 0 and tainted_var in paren_section[:close]:
                                is_properly_sanitized = True
                                reason = f"{sanitizer_name} wraps {tainted_var} (text fallback)"

        if found and not is_properly_sanitized:
            reason = f"Sanitizers found ({', '.join(found)}) but not applied to tainted value"

        return found, is_properly_sanitized, reason

    # ---- AST helpers for sanitizer checking ----

    @staticmethod
    def _match_sanitizer_name(callee_name: str) -> Optional[str]:
        """Check if a callee name matches any known sanitizer."""
        for san_name in SANITIZERS:
            if san_name in callee_name:
                return san_name
        return None

    def _call_wraps_variable(self, call_node: ASTNode, var_name: str) -> bool:
        """Check if *var_name* appears as an argument of *call_node* via AST."""
        for child in (call_node.children if hasattr(call_node, 'children') else []):
            if child.type in ('arguments', 'Arguments'):
                for arg in (child.children if hasattr(child, 'children') else []):
                    arg_name = self.parser.get_identifier_name(arg)
                    if arg_name and var_name in arg_name:
                        return True
            # Direct identifier child (some tree-sitter grammars)
            arg_name = self.parser.get_identifier_name(child)
            if arg_name and var_name == arg_name:
                return True
        return False

    def _safe_node_text(self, node: ASTNode, field: str = '') -> str:
        """Get text of a node or a named field child, safely."""
        try:
            target = node
            if field:
                child = node.child_by_field_name(field) if hasattr(node, 'child_by_field_name') else None
                if child:
                    target = child
                else:
                    return ''
            txt = target.text
            if txt:
                return txt
            raw = target.node if hasattr(target, 'node') else target
            if hasattr(raw, 'start_byte') and hasattr(raw, 'end_byte') and self.source_code:
                return self.source_code[raw.start_byte:raw.end_byte]
        except Exception:
            pass
        return ''
    
    @staticmethod
    def _strip_comments(code: str) -> str:
        """Strip JavaScript comments to avoid false matches (no regex)."""
        result: List[str] = []
        i = 0
        length = len(code)
        in_single_quote = False
        in_double_quote = False
        in_template = False

        while i < length:
            ch = code[i]

            # Track string literals so we don't strip inside them
            if ch == "'" and not in_double_quote and not in_template:
                in_single_quote = not in_single_quote
                result.append(ch)
                i += 1
                continue
            if ch == '"' and not in_single_quote and not in_template:
                in_double_quote = not in_double_quote
                result.append(ch)
                i += 1
                continue
            if ch == '`' and not in_single_quote and not in_double_quote:
                in_template = not in_template
                result.append(ch)
                i += 1
                continue

            # Skip escaped characters inside strings
            if ch == '\\' and (in_single_quote or in_double_quote or in_template):
                result.append(ch)
                i += 1
                if i < length:
                    result.append(code[i])
                    i += 1
                continue

            if in_single_quote or in_double_quote or in_template:
                result.append(ch)
                i += 1
                continue

            # Single-line comment
            if ch == '/' and i + 1 < length and code[i + 1] == '/':
                # Skip until end of line
                while i < length and code[i] != '\n':
                    i += 1
                continue

            # Multi-line comment
            if ch == '/' and i + 1 < length and code[i + 1] == '*':
                i += 2
                while i + 1 < length:
                    if code[i] == '*' and code[i + 1] == '/':
                        i += 2
                        break
                    i += 1
                else:
                    i = length  # unterminated comment
                continue

            result.append(ch)
            i += 1

        return ''.join(result)
    
    def _check_sanitizers_inline(self, node: ASTNode, tainted_var: str = "") -> Tuple[List[str], bool, str]:
        """
        Check for sanitizers in the same expression subtree via AST.

        Walks the children of *node* looking for CallExpression nodes whose
        callee matches a known sanitizer and whose arguments include *tainted_var*.

        Returns:
            Tuple of (sanitizers_found, is_properly_sanitized, reason)
        """
        found: List[str] = []
        is_properly_sanitized = False
        reason = ""

        # Walk the subtree rooted at this node
        for sub in self.parser.walk(node.node):
            if sub.type in ('Comment', 'comment', 'line_comment', 'block_comment'):
                continue

            if sub.type in ('CallExpression', 'call_expression'):
                callee_name = self.parser.get_callee_name(ASTNode(sub) if not isinstance(sub, ASTNode) else sub)
                if not callee_name:
                    continue

                matched = self._match_sanitizer_name(callee_name)
                if matched:
                    found.append(matched)
                    if tainted_var:
                        wrapped_node = ASTNode(sub) if not isinstance(sub, ASTNode) else sub
                        if self._call_wraps_variable(wrapped_node, tainted_var):
                            is_properly_sanitized = True
                            reason = f"{matched} wraps {tainted_var} in expression"

        # Text fallback for cases where AST subtree is shallow
        if not found:
            code = node.get_source(self.source_code) if self.source_code else ""
            code_no_comments = self._strip_comments(code)
            for sanitizer_name in SANITIZERS:
                if sanitizer_name in code_no_comments:
                    found.append(sanitizer_name)
                    if tainted_var:
                        san_call = f"{sanitizer_name}("
                        idx = code_no_comments.find(san_call)
                        if idx >= 0:
                            rest = code_no_comments[idx + len(san_call):]
                            close = rest.find(')')
                            if close >= 0 and tainted_var in rest[:close]:
                                is_properly_sanitized = True
                                reason = f"{sanitizer_name} wraps {tainted_var} in expression (text fallback)"

        if found and not is_properly_sanitized:
            reason = f"Sanitizers present ({', '.join(found)}) but may not wrap tainted value"

        return found, is_properly_sanitized, reason
    
    def _calculate_flow_confidence(self, flow: TaintFlow) -> float:
        """
        Calculate confidence score for a taint flow.
        
        Enhanced to account for:
        - Proper sanitization (wrapping vs just presence)
        - Interprocedural flow complexity
        - Source and sink types
        """
        confidence = 0.8  # Base confidence
        
        # Reduce if properly sanitized (valid wrapping)
        if flow.is_sanitized and flow.sanitization_valid:
            confidence *= 0.1  # Very low - properly sanitized
        elif flow.sanitizers_found and not flow.sanitization_valid:
            # Sanitizers present but not applied - still high risk!
            # This catches the "DOMPurify in comment" bypass
            confidence *= 0.95  # Only slight reduction
        
        # Higher confidence for direct URL sources (easily controlled by attacker)
        if flow.source.taint_type == TaintType.URL:
            confidence *= 1.2
        
        # Higher confidence for XSS sinks (high impact)
        if flow.sink.category == 'xss':
            confidence *= 1.1
        
        # Slightly lower for eval (often has legitimate uses)
        if flow.sink.category == 'eval':
            confidence *= 0.95
        
        return min(confidence, 1.0)
    
    def get_unsanitized_flows(self) -> List[TaintFlow]:
        """Get only unsanitized taint flows."""
        return [f for f in self.flows if not f.is_sanitized]
    
    def get_flows_by_category(self, category: str) -> List[TaintFlow]:
        """Get flows by sink category."""
        return [f for f in self.flows if f.sink.category == category]
    
    # =========================================================================
    # React/JSX Prop Drilling Support
    # =========================================================================
    
    def _track_jsx_props(self, ast: Any) -> None:
        """
        Track tainted values passed as props to JSX components.
        
        If a tainted variable is passed into a React component as a prop:
            <MyComponent data={taintedVar} />
        
        We register 'props.data' as a new taint source for the scope of MyComponent.
        This enables interprocedural taint tracking through React's prop drilling pattern.
        """
        for node in self.parser.walk(ast):
            # Handle JSX elements (tree-sitter types)
            if node.type in ('JSXElement', 'JSXSelfClosingElement', 
                            'jsx_element', 'jsx_self_closing_element'):
                self._process_jsx_element(node)
        
        # Also use regex fallback for JSX detection if AST doesn't have JSX nodes
        if not self.jsx_prop_taints and self.source_code:
            self._track_jsx_props_regex()
    
    def _process_jsx_element(self, node: ASTNode) -> None:
        """
        Process a JSX element to extract component name and props.
        
        Handles:
        - <Component prop={value} />
        - <Component prop={taintedVar} />
        - <Component {...spreadProps} />
        """
        # Get component name from opening element
        component_name = self._get_jsx_component_name(node)
        if not component_name:
            return
        
        # Skip lowercase HTML elements (div, span, etc.) - focus on components
        if component_name[0].islower() and component_name not in ('dangerouslySetInnerHTML',):
            # But check for dangerous attributes on HTML elements
            self._check_dangerous_jsx_attributes(node, component_name)
            return
        
        # Get attributes/props
        attributes = self._get_jsx_attributes(node)
        
        for prop_name, prop_value_node, prop_value_text in attributes:
            # Check if the prop value is a tainted variable
            if prop_value_text in self.variables:
                source = self.variables[prop_value_text]
                
                # Register this as a tainted prop for the component
                jsx_taint = JSXPropTaint(
                    component_name=component_name,
                    prop_name=prop_name,
                    tainted_value=prop_value_text,
                    source=source,
                    line=node.line
                )
                self.jsx_prop_taints.append(jsx_taint)
                
                # Create a new taint source for the receiving component's scope
                # This enables tracking: <Child data={tainted} /> -> Child receives props.data as tainted
                prop_path = f"props.{prop_name}"
                self.variables[prop_path] = TaintSource(
                    name=prop_path,
                    taint_type=source.taint_type,
                    node=node,
                    line=node.line,
                    description=f"Tainted via prop drilling from {prop_value_text}"
                )
                
                # Also track component-specific prop scope
                if component_name not in self.component_props:
                    self.component_props[component_name] = {}
                self.component_props[component_name][prop_name] = source
                
                logger.debug(f"Tracked tainted prop: {component_name}.{prop_name} <- {prop_value_text}")
            
            # Check for dangerouslySetInnerHTML specifically
            if prop_name == 'dangerouslySetInnerHTML':
                self._handle_dangerous_set_inner_html(node, prop_value_node, prop_value_text)
    
    def _get_jsx_component_name(self, node: ASTNode) -> Optional[str]:
        """Extract component name from JSX element."""
        # Tree-sitter: look for jsx_opening_element or the element itself
        raw_node = node.node if isinstance(node, ASTNode) else node
        
        # Try to find opening element child
        for child in self._get_node_children(node):
            child_type = getattr(child, 'type', None)
            if not child_type:
                child_type = child.type if isinstance(child, ASTNode) else str(type(child))
            
            if child_type in ('jsx_opening_element', 'JSXOpeningElement', 
                             'jsx_self_closing_element', 'JSXSelfClosingElement'):
                # Get the name (first identifier child)
                for sub_child in self._get_node_children(child):
                    sub_type = getattr(sub_child, 'type', '')
                    if isinstance(sub_child, ASTNode):
                        sub_type = sub_child.type
                    if sub_type in ('identifier', 'Identifier', 'jsx_identifier',
                                   'member_expression', 'MemberExpression'):
                        return self.parser.get_identifier_name(sub_child)
        
        # Try direct children of self-closing element
        if node.type in ('jsx_self_closing_element', 'JSXSelfClosingElement'):
            for child in self._get_node_children(node):
                child_type = getattr(child, 'type', None)
                if isinstance(child, ASTNode):
                    child_type = child.type
                if child_type in ('identifier', 'Identifier', 'jsx_identifier'):
                    return self.parser.get_identifier_name(child)
        
        return None
    
    def _get_jsx_attributes(self, node: ASTNode) -> List[Tuple[str, Any, str]]:
        """
        Extract JSX attributes from element.
        
        Returns list of (prop_name, value_node, value_text) tuples.
        """
        attributes = []
        
        for child in self._get_node_children(node):
            child_type = getattr(child, 'type', '')
            if isinstance(child, ASTNode):
                child_type = child.type
            
            # Look for JSX opening element or the element itself
            if child_type in ('jsx_opening_element', 'JSXOpeningElement',
                             'jsx_self_closing_element', 'JSXSelfClosingElement'):
                attributes.extend(self._extract_attributes_from_element(child))
            elif child_type in ('jsx_attribute', 'JSXAttribute'):
                attr = self._parse_jsx_attribute(child)
                if attr:
                    attributes.append(attr)
        
        return attributes
    
    def _extract_attributes_from_element(self, element_node: Any) -> List[Tuple[str, Any, str]]:
        """Extract attributes from a JSX opening/self-closing element."""
        attributes = []
        
        for child in self._get_node_children(element_node):
            child_type = getattr(child, 'type', '')
            if isinstance(child, ASTNode):
                child_type = child.type
            
            if child_type in ('jsx_attribute', 'JSXAttribute'):
                attr = self._parse_jsx_attribute(child)
                if attr:
                    attributes.append(attr)
            elif child_type in ('jsx_expression', 'JSXSpreadAttribute'):
                # Handle spread: {...props}
                spread_text = self.parser.get_identifier_name(child)
                if spread_text and spread_text in self.variables:
                    # All props from spread object are potentially tainted
                    attributes.append(('...spread', child, spread_text))
        
        return attributes
    
    def _parse_jsx_attribute(self, attr_node: Any) -> Optional[Tuple[str, Any, str]]:
        """
        Parse a single JSX attribute.
        
        Handles:
        - name="value" (string literal)
        - name={expression} (JSX expression)
        - name={variable} (identifier)
        """
        raw_node = attr_node.node if isinstance(attr_node, ASTNode) else attr_node
        
        prop_name = None
        value_node = None
        value_text = ""
        
        children = self._get_node_children(attr_node)
        
        for i, child in enumerate(children):
            child_type = getattr(child, 'type', '')
            if isinstance(child, ASTNode):
                child_type = child.type
            
            # Prop name (identifier)
            if child_type in ('identifier', 'Identifier', 'jsx_identifier', 
                             'property_identifier'):
                if prop_name is None:
                    prop_name = self.parser.get_identifier_name(child)
            
            # Prop value - expression container
            elif child_type in ('jsx_expression', 'JSXExpressionContainer'):
                value_node = child
                # Get the expression inside {}
                for expr_child in self._get_node_children(child):
                    expr_type = getattr(expr_child, 'type', '')
                    if isinstance(expr_child, ASTNode):
                        expr_type = expr_child.type
                    if expr_type in ('identifier', 'Identifier'):
                        value_text = self.parser.get_identifier_name(expr_child)
                        break
                    elif expr_type in ('member_expression', 'MemberExpression'):
                        value_text = self.parser.get_identifier_name(expr_child)
                        break
            
            # String literal value
            elif child_type in ('string', 'Literal', 'string_fragment'):
                text = getattr(child, 'text', None)
                if isinstance(text, bytes):
                    text = text.decode('utf-8')
                value_text = text.strip('"\"') if text else ""
                value_node = child
        
        if prop_name:
            return (prop_name, value_node, value_text or "")
        
        return None
    
    def _check_dangerous_jsx_attributes(self, node: ASTNode, element_name: str) -> None:
        """
        Check for dangerous attributes on HTML elements in JSX.
        
        Specifically looks for:
        - href="javascript:..." or href={`javascript:${...}`}
        - src="javascript:..."
        - onclick etc. with tainted values
        """
        attributes = self._get_jsx_attributes(node)
        
        for prop_name, value_node, value_text in attributes:
            # Check for javascript: URIs
            if prop_name in ('href', 'src', 'action', 'formaction'):
                if value_text.startswith('javascript:'):
                    self.sinks.append(TaintSink(
                        name=f"{prop_name}=javascript:",
                        category="xss",
                        node=node,
                        line=node.line,
                        description=f"JSX javascript: URI in {prop_name} attribute"
                    ))
                # Check if value is tainted and flows to URI attribute
                elif value_text in self.variables:
                    source = self.variables[value_text]
                    # Create flow for tainted href/src
                    sink = TaintSink(
                        name=f"{element_name}.{prop_name}",
                        category="redirect" if prop_name == 'href' else "xss",
                        node=node,
                        line=node.line,
                        description=f"Tainted value in JSX {prop_name} attribute"
                    )
                    self.sinks.append(sink)
            
            # Check for event handlers with tainted values
            if prop_name.startswith('on') and value_text in self.variables:
                self.sinks.append(TaintSink(
                    name=f"{element_name}.{prop_name}",
                    category="xss",
                    node=node,
                    line=node.line,
                    description=f"Tainted value in JSX event handler {prop_name}"
                ))
    
    def _handle_dangerous_set_inner_html(self, node: ASTNode, value_node: Any, value_text: str) -> None:
        """
        Handle dangerouslySetInnerHTML prop - always a critical sink.
        
        Pattern: <div dangerouslySetInnerHTML={{__html: value}} />
        """
        # This is always a sink - check if the value is tainted
        sink = TaintSink(
            name="dangerouslySetInnerHTML",
            category="xss",
            node=node,
            line=node.line,
            description="React dangerouslySetInnerHTML - CRITICAL XSS vector"
        )
        self.sinks.append(sink)
        
        # Try to extract the __html value
        if value_text in self.variables or self._contains_tainted_var(value_text):
            source = self.variables.get(value_text)
            if source:
                flow = TaintFlow(
                    source=source,
                    sink=sink,
                    path=[source.node, node],
                    confidence=0.95  # High confidence - direct dangerous sink
                )
                self.flows.append(flow)
    
    def _contains_tainted_var(self, text: str) -> bool:
        """Check if text contains any tainted variable."""
        for var_name in self.variables:
            if var_name in text:
                return True
        return False
    
    def _track_jsx_props_regex(self) -> None:
        """
        Fallback JSX prop tracking using text scanning when AST has no JSX nodes.

        Instead of regex, we tokenize lines looking for JSX-like patterns:
        - Lines starting with '<' followed by a PascalCase component name
        - Attribute assignments in the form  name={ident}
        - dangerouslySetInnerHTML={{__html: value}}
        - javascript: URIs in href/src attributes

        This is intentionally simple text scanning (not regex) to satisfy the
        zero-regex-for-parsing constraint while still providing a safety net
        when the AST parser lacks JSX grammar support.
        """
        if not self.source_code:
            return

        lines = self.source_code.split('\n')

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()

            # --- Detect JSX component opening tags ---
            # Look for < followed by PascalCase identifier (uppercase start)
            lt_idx = stripped.find('<')
            if lt_idx < 0:
                continue

            rest = stripped[lt_idx + 1:].lstrip()
            if not rest or not rest[0].isupper():
                # Also check for dangerous HTML element attributes even if lowercase
                self._scan_line_for_dangerous_attrs(stripped, line_num)
                continue

            # Extract component name (sequence of alphanumeric chars)
            comp_name = ''
            idx = 0
            while idx < len(rest) and (rest[idx].isalnum() or rest[idx] == '_'):
                comp_name += rest[idx]
                idx += 1

            if not comp_name:
                continue

            attrs_text = rest[idx:]

            # --- Extract prop={value} pairs via character scanning ---
            pos = 0
            while pos < len(attrs_text):
                # Find '={'
                eq_brace = attrs_text.find('={', pos)
                if eq_brace < 0:
                    break

                # Walk backwards to get prop name
                pn_end = eq_brace
                pn_start = pn_end - 1
                while pn_start >= 0 and (attrs_text[pn_start].isalnum() or attrs_text[pn_start] in ('_', '-')):
                    pn_start -= 1
                pn_start += 1
                prop_name = attrs_text[pn_start:pn_end]

                # Walk forward to find matching '}'
                brace_start = eq_brace + 1  # position of '{'
                depth = 0
                val_start = brace_start + 1
                val_end = val_start
                for ci in range(brace_start, len(attrs_text)):
                    ch = attrs_text[ci]
                    if ch == '{':
                        depth += 1
                    elif ch == '}':
                        depth -= 1
                        if depth == 0:
                            val_end = ci
                            break

                prop_value = attrs_text[val_start:val_end].strip()
                pos = val_end + 1

                if not prop_name or not prop_value:
                    continue

                # --- dangerouslySetInnerHTML ---
                if prop_name == 'dangerouslySetInnerHTML':
                    # value should be like {__html: someVar}
                    html_key = '__html:'
                    hi = prop_value.find(html_key)
                    if hi >= 0:
                        html_val = prop_value[hi + len(html_key):].strip().rstrip('}')
                        sink = TaintSink(
                            name="dangerouslySetInnerHTML",
                            category="xss",
                            node=None,
                            line=line_num,
                            description="React dangerouslySetInnerHTML (text-scan detected)"
                        )
                        self.sinks.append(sink)
                    continue

                # --- Track tainted prop values ---
                if prop_value in self.variables:
                    source = self.variables[prop_value]
                    jsx_taint = JSXPropTaint(
                        component_name=comp_name,
                        prop_name=prop_name,
                        tainted_value=prop_value,
                        source=source,
                        line=line_num
                    )
                    self.jsx_prop_taints.append(jsx_taint)

                    prop_path = f"props.{prop_name}"
                    self.variables[prop_path] = TaintSource(
                        name=prop_path,
                        taint_type=source.taint_type,
                        node=source.node,
                        line=line_num,
                        description=f"Tainted via prop drilling from {prop_value}"
                    )

    def _scan_line_for_dangerous_attrs(self, line: str, line_num: int) -> None:
        """Scan a single line for dangerous attribute patterns without regex."""
        # Check for javascript: URIs in href/src
        for attr in ('href=', 'src='):
            attr_idx = line.find(attr)
            if attr_idx < 0:
                continue
            after = line[attr_idx + len(attr):].lstrip()
            # Check both quoted and expression forms
            for prefix in ('"javascript:', "'javascript:", '{"javascript:', "{'javascript:",
                           '{`javascript:'):
                if after.startswith(prefix):
                    attr_name = attr.rstrip('=')
                    sink = TaintSink(
                        name=f"{attr_name}=javascript:",
                        category="xss",
                        node=None,
                        line=line_num,
                        description=f"JSX javascript: URI in {attr_name} (text-scan detected)"
                    )
                    self.sinks.append(sink)
                    break
    
    def get_jsx_prop_taints(self) -> List[JSXPropTaint]:
        """Get all tracked JSX prop taints for reporting."""
        return self.jsx_prop_taints
    
    def get_component_tainted_props(self, component_name: str) -> Dict[str, TaintSource]:
        """Get tainted props for a specific component."""
        return self.component_props.get(component_name, {})
