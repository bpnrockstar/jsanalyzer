"""
Inter-File Taint Analyzer (AST-Powered, Zero-Regex Parsing).

Tracks data flow across JavaScript module boundaries using proper AST traversal
and a Code Property Graph (CPG) for path-based reachability analysis.

Architecture:
  1. AST Extraction — tree-sitter (or esprima fallback) walks every file once.
     Export/Import nodes are resolved by node type, NOT by regex.
  2. Dependency Graph — a directed graph (file → file) built from resolved imports.
  3. Taint Propagation — each exported definition is walked for TAINT_SOURCES;
     each importing file's sinks are checked against the import map.
  4. Reachability — _trace_data_flow() does BFS on the module graph to find
     multi-hop taint chains (A exports → B re-exports → C sinks).

This is a CRITICAL enhancement for detecting vulnerabilities that span multiple files,
which account for 30-40% of real-world vulnerabilities.
"""

import json
import logging
from typing import Dict, List, Set, Optional, Any, Tuple, Deque
from dataclasses import dataclass, field
from pathlib import Path
from collections import defaultdict, deque

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.taint_engine import TaintSource, TaintSink, TaintFlow, TaintType

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes — public API, unchanged
# ---------------------------------------------------------------------------

@dataclass
class ModuleExport:
    """Represents an exported value from a module."""
    name: str                          # Export name (default, named)
    file_path: str                     # Source file
    line: int                          # Definition line
    is_tainted: bool = False           # Does it return tainted data?
    taint_sources: List[str] = field(default_factory=list)  # Sources it uses
    is_function: bool = False          # Is it a function?
    params_tainted: Set[int] = field(default_factory=set)   # Which params flow to sinks


@dataclass
class ModuleImport:
    """Represents an imported value in a module."""
    name: str                          # Local binding name
    source_module: str                 # Module path
    original_name: str                 # Original export name
    file_path: str                     # Importing file
    line: int                          # Import line


@dataclass
class CrossFileFlow:
    """A taint flow that spans multiple files."""
    source_file: str
    source_export: str
    source_line: int
    sink_file: str
    sink_expression: str
    sink_line: int
    import_chain: List[str]            # Files in the import chain
    taint_type: TaintType
    confidence: float = 0.0


# ---------------------------------------------------------------------------
# Helper — lightweight directed graph (no external dep needed)
# ---------------------------------------------------------------------------

class _DirectedGraph:
    """
    Minimal directed graph backed by adjacency dict.
    Used for the module dependency graph and reachability queries.
    """

    def __init__(self):
        self._adj: Dict[str, Set[str]] = defaultdict(set)     # node → set of successors
        self._radj: Dict[str, Set[str]] = defaultdict(set)    # node → set of predecessors

    def add_edge(self, source: str, target: str) -> None:
        self._adj[source].add(target)
        self._radj[target].add(source)
        # Ensure both nodes exist in both dicts
        if source not in self._radj:
            self._radj[source] = set()
        if target not in self._adj:
            self._adj[target] = set()

    @property
    def nodes(self) -> Set[str]:
        return set(self._adj.keys()) | set(self._radj.keys())

    def successors(self, node: str) -> Set[str]:
        return self._adj.get(node, set())

    def predecessors(self, node: str) -> Set[str]:
        return self._radj.get(node, set())

    def has_path(self, source: str, target: str) -> Tuple[bool, List[str]]:
        """BFS from *source* to *target*. Returns (reachable, path)."""
        if source == target:
            return True, [source]
        visited: Set[str] = set()
        queue: Deque[Tuple[str, List[str]]] = deque([(source, [source])])
        while queue:
            current, path = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            for neighbor in self._adj.get(current, set()):
                new_path = path + [neighbor]
                if neighbor == target:
                    return True, new_path
                queue.append((neighbor, new_path))
        return False, []

    def __len__(self) -> int:
        return len(self.nodes)


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

class InterFileTaintAnalyzer:
    """
    Analyzes taint flow across JavaScript module boundaries using AST traversal
    and a Code Property Graph (directed module dependency graph).

    Workflow:
    1. Parse every file into an AST via ASTParser (tree-sitter / esprima).
    2. Walk the AST to extract Export and Import nodes — zero regex parsing.
    3. Build a directed module dependency graph.
    4. For each export, walk its definition subtree for TAINT_SOURCES.
    5. In consuming files, walk sinks and check if the used identifier traces
       back to a tainted export via the dependency graph.
    6. Generate cross-file vulnerability reports with reachability confidence.
    """

    # Known taint sources (extended)
    TAINT_SOURCES = {
        # Browser DOM sources
        'location.hash', 'location.search', 'location.href', 'location.pathname',
        'document.URL', 'document.referrer', 'document.documentURI', 'window.name',
        'document.cookie',
        # Web Storage
        'localStorage.getItem', 'sessionStorage.getItem',
        'localStorage', 'sessionStorage',
        # React Router hooks
        'useParams', 'useSearchParams', 'useLocation', 'useRouter',
        # Express / Node request
        'req.body', 'req.query', 'req.params', 'req.headers',
        'request.body', 'request.query', 'request.params',
        # PostMessage
        'event.data', 'e.data', 'evt.data', 'message.data',
        # URL API
        'URL', 'URLSearchParams',
        # Fetch / XHR response (output can be tainted when used as input)
        'response.json', 'response.text',
        # jQuery
        '$.ajax', 'jQuery.ajax',
    }

    # Known sinks (extended)
    TAINT_SINKS = {
        # DOM XSS
        'innerHTML', 'outerHTML', 'document.write', 'document.writeln',
        'insertAdjacentHTML',
        # Code injection
        'eval', 'Function', 'setTimeout', 'setInterval',
        # Open redirect
        'location.href', 'location.assign', 'location.replace', 'window.open',
        # React-specific
        'dangerouslySetInnerHTML',
        # Vue-specific
        'v-html',
        # Angular
        '[innerHTML]', 'bypassSecurityTrustHtml',
        # jQuery DOM sinks
        '.html(', '.append(', '.prepend(', '.after(', '.before(',
        # Server-side
        'res.send', 'res.write', 'child_process.exec', 'child_process.execSync',
    }

    # Node types that represent function-like definitions
    _FUNC_TYPES = frozenset({
        'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
        'MethodDefinition',
        # Raw tree-sitter names (in case normalization is skipped)
        'function_declaration', 'function_expression', 'arrow_function',
        'method_definition',
    })

    def __init__(self):
        self.parser = ASTParser()
        self.exports: Dict[str, List[ModuleExport]] = defaultdict(list)
        self.imports: Dict[str, List[ModuleImport]] = defaultdict(list)
        self.module_graph: _DirectedGraph = _DirectedGraph()
        # Cache of parsed ASTs keyed by file_path
        self._ast_cache: Dict[str, Any] = {}
        self.cross_file_flows: List[CrossFileFlow] = []

    # ------------------------------------------------------------------
    # Public entry points (API unchanged)
    # ------------------------------------------------------------------

    def analyze_directory(self, directory: Path) -> List[CrossFileFlow]:
        """
        Analyze all JavaScript files in a directory for cross-file taint.

        Args:
            directory: Path to directory containing JS files

        Returns:
            List of cross-file taint flows
        """
        js_files = (
            list(directory.rglob('*.js')) + list(directory.rglob('*.jsx')) +
            list(directory.rglob('*.ts')) + list(directory.rglob('*.tsx'))
        )

        logger.info(f"[InterFileTaint] Analyzing {len(js_files)} files for cross-file taint")

        file_contents: Dict[str, str] = {}
        for fp in js_files:
            try:
                file_contents[str(fp)] = fp.read_text(encoding='utf-8', errors='ignore')
            except Exception as e:
                logger.debug(f"Error reading {fp}: {e}")

        return self.analyze_files(file_contents)

    def analyze_files(self, files: Dict[str, str]) -> List[CrossFileFlow]:
        """
        Analyze a dictionary of file paths to content.

        Args:
            files: Dict mapping file paths to their content

        Returns:
            List of cross-file taint flows
        """
        # Reset state for re-entrant calls
        self.exports = defaultdict(list)
        self.imports = defaultdict(list)
        self.module_graph = _DirectedGraph()
        self._ast_cache = {}
        self.cross_file_flows = []

        # Phase 1: Parse all files into ASTs, extract exports & imports
        for file_path, content in files.items():
            try:
                ast = self.parser.parse(content)
                if ast is None:
                    logger.debug(f"[InterFileTaint] AST parse returned None for {file_path}")
                    continue
                self._ast_cache[file_path] = ast
                self._extract_exports_ast(ast, content, file_path)
                self._extract_imports_ast(ast, content, file_path)
            except Exception as e:
                logger.debug(f"[InterFileTaint] Error parsing {file_path}: {e}")

        # Phase 2: Build directed module dependency graph
        self._build_module_graph()

        # Phase 3: Walk each exported definition's subtree for taint sources
        self._identify_tainted_exports(files)

        # Phase 4: Walk sinks in every file; link to tainted imports via graph
        for file_path, content in files.items():
            try:
                ast = self._ast_cache.get(file_path)
                if ast:
                    self._find_cross_file_sinks_ast(ast, content, file_path)
            except Exception as e:
                logger.debug(f"[InterFileTaint] Error analyzing sinks in {file_path}: {e}")

        logger.info(f"[InterFileTaint] Found {len(self.cross_file_flows)} cross-file taint flows")
        return self.cross_file_flows

    # ------------------------------------------------------------------
    # AST-based export extraction (replaces regex _extract_exports)
    # ------------------------------------------------------------------

    def _extract_exports_ast(self, ast: Any, content: str, file_path: str) -> None:
        """
        Walk the AST and extract all ES module exports + CommonJS exports.

        Handles:
          - export const/let/var/function/class NAME …
          - export default NAME / export default function …
          - export { a, b as c }
          - export { x } from './other'  (re-exports)
          - module.exports = … / module.exports.foo = …
          - exports.foo = …
        """
        for node in self.parser.walk(ast):
            try:
                ntype = node.type

                # --- ES Module exports ---
                if ntype in ('ExportDeclaration', 'export_statement'):
                    self._handle_export_node(node, content, file_path)

                # --- CommonJS: module.exports = … / module.exports.X = … ---
                elif ntype in ('AssignmentExpression', 'assignment_expression'):
                    self._handle_cjs_export(node, content, file_path)

            except Exception as e:
                logger.debug(f"[InterFileTaint] Export extraction error in {file_path}: {e}")

    def _handle_export_node(self, node: ASTNode, content: str, file_path: str) -> None:
        """Process a single ExportDeclaration / export_statement AST node."""
        text = self._node_text(node, content)
        line = node.line or 1

        children = node.children if hasattr(node, 'children') else []

        # Detect 'default' keyword
        is_default = any(
            self._node_text(c, content).strip() == 'default'
            for c in children
            if self._raw_type(c) in ('default', 'identifier', 'property_identifier')
               or self._node_text(c, content).strip() == 'default'
        )

        for child in children:
            ctype = child.type
            ctext = self._node_text(child, content).strip()

            # Skip keywords / punctuation
            if ctype in ('Comment', 'comment', '') or ctext in (
                'export', 'default', 'from', '{', '}', ',', ';', 'as',
            ):
                continue

            # Declaration child (function_declaration, variable_declaration, class_declaration …)
            if ctype in (
                'FunctionDeclaration', 'function_declaration',
                'ClassDeclaration', 'class_declaration',
            ):
                name = self._declaration_name(child, content)
                if name:
                    export_name = 'default' if is_default else name
                    self.exports[file_path].append(ModuleExport(
                        name=export_name,
                        file_path=file_path,
                        line=child.line or line,
                        is_function=True,
                    ))

            elif ctype in ('VariableDeclaration', 'variable_declaration'):
                # export const a = …, b = …
                for vd in self._variable_declarator_children(child):
                    vname = self._declaration_name(vd, content)
                    if vname:
                        is_func = self._contains_function(vd, content)
                        export_name = 'default' if is_default else vname
                        self.exports[file_path].append(ModuleExport(
                            name=export_name,
                            file_path=file_path,
                            line=vd.line or line,
                            is_function=is_func,
                        ))

            # export { a, b as c }  — the export_clause / named specifiers
            elif ctype in ('export_clause', 'ExportNamedDeclaration', 'named_exports'):
                self._handle_export_clause(child, content, file_path, line)

            # export default <expression> (identifier, call, arrow, etc.)
            elif is_default and ctype not in ('string', 'Literal', 'template_string'):
                name = self._identifier_text(child, content) or 'default'
                is_func = ctype in self._FUNC_TYPES
                self.exports[file_path].append(ModuleExport(
                    name='default',
                    file_path=file_path,
                    line=child.line or line,
                    is_function=is_func,
                ))

    def _handle_export_clause(self, clause_node: ASTNode, content: str,
                              file_path: str, fallback_line: int) -> None:
        """Handle `export { a, b as c }` clause."""
        for child in (clause_node.children if hasattr(clause_node, 'children') else []):
            ctype = child.type
            if ctype in ('export_specifier', 'ExportSpecifier'):
                # The first identifier is the local name, optional 'as' alias is the exported name
                ids = [
                    c for c in (child.children if hasattr(child, 'children') else [])
                    if self._raw_type(c) in (
                        'identifier', 'property_identifier', 'Identifier',
                        'shorthand_property_identifier',
                    )
                ]
                if ids:
                    # If there's an alias (export { foo as bar }), the *exported* name is last
                    local_name = self._node_text(ids[0], content).strip()
                    exported_name = self._node_text(ids[-1], content).strip() if len(ids) > 1 else local_name
                    self.exports[file_path].append(ModuleExport(
                        name=exported_name,
                        file_path=file_path,
                        line=child.line or fallback_line,
                    ))

    def _handle_cjs_export(self, node: ASTNode, content: str, file_path: str) -> None:
        """
        Handle CommonJS-style exports:
          module.exports = X
          module.exports.foo = X
          exports.foo = X
        """
        text = self._node_text(node, content)
        # We only care about assignments whose left side is module.exports or exports.
        left_node = node.child_by_field_name('left') if hasattr(node, 'child_by_field_name') else None
        if left_node is None:
            # Try children[0] (tree-sitter sometimes)
            children = node.children if hasattr(node, 'children') else []
            left_node = children[0] if children else None
        if left_node is None:
            return

        left_text = self._node_text(left_node, content).strip()

        if left_text == 'module.exports':
            # Could be module.exports = { a, b } or module.exports = someFunc
            right_node = node.child_by_field_name('right') if hasattr(node, 'child_by_field_name') else None
            if right_node is None:
                children = node.children if hasattr(node, 'children') else []
                right_node = children[-1] if len(children) > 1 else None

            if right_node:
                rtype = right_node.type
                if rtype in ('ObjectExpression', 'object'):
                    # module.exports = { a, b, c }
                    for prop in (right_node.children if hasattr(right_node, 'children') else []):
                        pname = self._property_key_name(prop, content)
                        if pname:
                            self.exports[file_path].append(ModuleExport(
                                name=pname,
                                file_path=file_path,
                                line=prop.line or node.line or 1,
                            ))
                else:
                    # module.exports = singleValue
                    self.exports[file_path].append(ModuleExport(
                        name='default',
                        file_path=file_path,
                        line=node.line or 1,
                        is_function=rtype in self._FUNC_TYPES,
                    ))

        elif left_text.startswith('module.exports.') or left_text.startswith('exports.'):
            # module.exports.foo = … / exports.foo = …
            parts = left_text.split('.')
            export_name = parts[-1]
            if export_name and export_name not in ('exports', 'module'):
                self.exports[file_path].append(ModuleExport(
                    name=export_name,
                    file_path=file_path,
                    line=node.line or 1,
                ))

    # ------------------------------------------------------------------
    # AST-based import extraction (replaces regex _extract_imports)
    # ------------------------------------------------------------------

    def _extract_imports_ast(self, ast: Any, content: str, file_path: str) -> None:
        """
        Walk the AST and extract all ES module imports + CommonJS require() calls.

        Handles:
          - import { a, b as c } from 'mod'
          - import name from 'mod'
          - import * as ns from 'mod'
          - const x = require('mod')
          - const { a, b } = require('mod')
        """
        for node in self.parser.walk(ast):
            try:
                ntype = node.type

                # --- ES Module imports ---
                if ntype in ('ImportDeclaration', 'import_statement'):
                    self._handle_import_node(node, content, file_path)

                # --- CommonJS require() ---
                elif ntype in ('VariableDeclaration', 'variable_declaration'):
                    self._handle_cjs_require(node, content, file_path)

            except Exception as e:
                logger.debug(f"[InterFileTaint] Import extraction error in {file_path}: {e}")

    def _handle_import_node(self, node: ASTNode, content: str, file_path: str) -> None:
        """Process a single ImportDeclaration / import_statement AST node."""
        line = node.line or 1
        children = node.children if hasattr(node, 'children') else []

        # Find the module source string
        module_path = self._extract_import_source(children, content)
        if not module_path:
            return
        resolved = self._resolve_module(module_path, file_path)

        for child in children:
            ctype = child.type

            # import { a, b as c } — named import clause
            if ctype in ('import_clause', 'named_imports', 'ImportSpecifier',
                         'import_specifier'):
                self._handle_import_clause_or_specifier(child, content, file_path,
                                                        resolved, line)

            # import defaultName  — default import (identifier right after 'import')
            elif ctype in ('Identifier', 'identifier') and self._node_text(child, content).strip() != 'import':
                ident = self._node_text(child, content).strip()
                if ident and ident not in ('from', 'as', 'import', '*'):
                    self.imports[file_path].append(ModuleImport(
                        name=ident,
                        source_module=resolved,
                        original_name='default',
                        file_path=file_path,
                        line=child.line or line,
                    ))

            # import * as ns
            elif ctype in ('namespace_import', 'NamespaceImport'):
                ns_name = self._first_identifier_text(child, content)
                if ns_name:
                    self.imports[file_path].append(ModuleImport(
                        name=ns_name,
                        source_module=resolved,
                        original_name='*',
                        file_path=file_path,
                        line=child.line or line,
                    ))

    def _handle_import_clause_or_specifier(self, node: ASTNode, content: str,
                                           file_path: str, resolved: str,
                                           fallback_line: int) -> None:
        """Recursively extract named import specifiers from a clause."""
        ntype = node.type
        children = node.children if hasattr(node, 'children') else []

        if ntype in ('import_specifier', 'ImportSpecifier'):
            ids = [
                c for c in children
                if self._raw_type(c) in (
                    'identifier', 'property_identifier', 'Identifier',
                    'shorthand_property_identifier',
                )
            ]
            if ids:
                original_name = self._node_text(ids[0], content).strip()
                local_name = self._node_text(ids[-1], content).strip() if len(ids) > 1 else original_name
                self.imports[file_path].append(ModuleImport(
                    name=local_name,
                    source_module=resolved,
                    original_name=original_name,
                    file_path=file_path,
                    line=node.line or fallback_line,
                ))
            return

        # Otherwise recurse into children (import_clause, named_imports, etc.)
        for child in children:
            ctype = child.type
            if ctype in ('import_specifier', 'ImportSpecifier',
                         'named_imports', 'import_clause',
                         'namespace_import', 'NamespaceImport'):
                self._handle_import_clause_or_specifier(child, content, file_path,
                                                        resolved, fallback_line)
            elif ctype in ('Identifier', 'identifier'):
                # Default import inside an import_clause
                ident = self._node_text(child, content).strip()
                if ident and ident not in ('from', 'as', 'import', '*', ',', '{', '}'):
                    self.imports[file_path].append(ModuleImport(
                        name=ident,
                        source_module=resolved,
                        original_name='default',
                        file_path=file_path,
                        line=child.line or fallback_line,
                    ))
            elif ctype in ('namespace_import', 'NamespaceImport'):
                ns_name = self._first_identifier_text(child, content)
                if ns_name:
                    self.imports[file_path].append(ModuleImport(
                        name=ns_name,
                        source_module=resolved,
                        original_name='*',
                        file_path=file_path,
                        line=child.line or fallback_line,
                    ))

    def _handle_cjs_require(self, node: ASTNode, content: str, file_path: str) -> None:
        """
        Handle CommonJS require patterns:
          const x = require('mod')
          const { a, b } = require('mod')
        """
        for child in (node.children if hasattr(node, 'children') else []):
            if child.type not in ('VariableDeclarator', 'variable_declarator'):
                continue

            vd_children = child.children if hasattr(child, 'children') else []
            # Find require() call in the value (right side)
            module_path = None
            for vc in vd_children:
                module_path = self._find_require_source(vc, content)
                if module_path:
                    break
            if not module_path:
                continue

            resolved = self._resolve_module(module_path, file_path)
            line = child.line or node.line or 1

            # Determine the left-hand binding
            name_node = vd_children[0] if vd_children else None
            if name_node is None:
                continue

            ntype = name_node.type
            if ntype in ('object_pattern', 'ObjectPattern'):
                # const { a, b } = require('mod')
                for prop_child in (name_node.children if hasattr(name_node, 'children') else []):
                    pname = self._identifier_text(prop_child, content)
                    if pname and pname not in ('{', '}', ',', ':'):
                        self.imports[file_path].append(ModuleImport(
                            name=pname,
                            source_module=resolved,
                            original_name=pname,
                            file_path=file_path,
                            line=prop_child.line or line,
                        ))
            elif ntype in ('Identifier', 'identifier'):
                binding = self._node_text(name_node, content).strip()
                if binding:
                    self.imports[file_path].append(ModuleImport(
                        name=binding,
                        source_module=resolved,
                        original_name='default',
                        file_path=file_path,
                        line=name_node.line or line,
                    ))

    # ------------------------------------------------------------------
    # Module resolution
    # ------------------------------------------------------------------

    def _resolve_module(self, module_path: str, from_file: str) -> str:
        """Resolve a module path relative to the importing file."""
        if not module_path.startswith('.'):
            return module_path  # External / bare specifier

        from_dir = Path(from_file).parent
        resolved = (from_dir / module_path).resolve()

        for ext in ('', '.js', '.jsx', '.ts', '.tsx', '/index.js', '/index.ts'):
            candidate = Path(str(resolved) + ext)
            if candidate.exists():
                return str(candidate)

        return str(resolved)

    # ------------------------------------------------------------------
    # Dependency graph construction
    # ------------------------------------------------------------------

    def _build_module_graph(self) -> None:
        """Build directed dependency graph from extracted imports."""
        for file_path, imps in self.imports.items():
            for imp in imps:
                self.module_graph.add_edge(imp.source_module, file_path)

    # ------------------------------------------------------------------
    # Taint identification — AST subtree walk (replaces brace-counting)
    # ------------------------------------------------------------------

    def _identify_tainted_exports(self, files: Dict[str, str]) -> None:
        """
        For every export, walk the AST subtree of the definition to check
        whether any TAINT_SOURCE appears.  If so, mark `is_tainted = True`
        and record which sources were found.
        """
        for file_path, export_list in self.exports.items():
            content = files.get(file_path)
            ast = self._ast_cache.get(file_path)
            if not content or not ast:
                continue

            for exp in export_list:
                try:
                    taint_sources = self._check_export_taint_ast(ast, content, exp)
                    if taint_sources:
                        exp.is_tainted = True
                        exp.taint_sources = taint_sources
                except Exception as e:
                    logger.debug(f"[InterFileTaint] Taint check error for {exp.name} in {file_path}: {e}")

    def _check_export_taint_ast(self, ast: Any, content: str,
                                export: ModuleExport) -> List[str]:
        """
        Walk the AST looking for the definition that matches *export.name* near
        *export.line*, then inspect its subtree for taint sources.
        Returns list of matched taint source names.
        """
        found_sources: List[str] = []
        target_name = export.name
        target_line = export.line

        # Walk the full AST; find a node whose name matches and is close to the line
        for node in self.parser.walk(ast):
            ntype = node.type
            node_line = node.line or 0

            # We look for function / variable declarations near the export line
            if ntype in self._FUNC_TYPES or ntype in (
                'VariableDeclarator', 'variable_declarator',
                'ClassDeclaration', 'class_declaration',
                'ExportDeclaration', 'export_statement',
            ):
                decl_name = self._declaration_name(node, content)
                if decl_name != target_name:
                    continue
                # Must be near the export line (within ±5 lines for multi-line sigs)
                if abs(node_line - target_line) > 5 and target_line != 0:
                    continue

                # Walk this node's subtree for taint sources
                for sub in self.parser.walk(node.node):
                    sub_text = self._node_text(ASTNode(sub), content)
                    for source in self.TAINT_SOURCES:
                        if source in sub_text and source not in found_sources:
                            found_sources.append(source)

                # Also check the node's own text for single-expression arrows
                node_text = self._node_text(node, content)
                for source in self.TAINT_SOURCES:
                    if source in node_text and source not in found_sources:
                        found_sources.append(source)

                if found_sources:
                    return found_sources

        # Fallback: if we didn't find a declaration node, search the whole file
        # around the export line for taint sources (handles edge cases)
        lines = content.split('\n')
        start = max(0, target_line - 1)
        end = min(len(lines), target_line + 30)
        snippet = '\n'.join(lines[start:end])
        for source in self.TAINT_SOURCES:
            if source in snippet and source not in found_sources:
                found_sources.append(source)

        return found_sources

    # ------------------------------------------------------------------
    # Cross-file sink detection — AST-based (replaces string-in-line)
    # ------------------------------------------------------------------

    def _find_cross_file_sinks_ast(self, ast: Any, content: str, file_path: str) -> None:
        """
        Walk the AST of a consuming file.  For every call/member expression
        that matches a known TAINT_SINK, check if any argument or assigned
        value traces back to a tainted import via the dependency graph.
        """
        file_imports = self.imports.get(file_path, [])
        if not file_imports:
            return

        # Build local import map:  local_name → ModuleImport
        import_map: Dict[str, ModuleImport] = {imp.name: imp for imp in file_imports}

        for node in self.parser.walk(ast):
            try:
                ntype = node.type
                node_text = self._node_text(node, content)
                node_line = node.line or 0

                # Detect sink usage via call expressions and member expressions
                sink_name: Optional[str] = None

                if ntype in ('CallExpression', 'call_expression'):
                    callee = self.parser.get_callee_name(node)
                    if callee:
                        for s in self.TAINT_SINKS:
                            if s in callee:
                                sink_name = s
                                break

                elif ntype in ('AssignmentExpression', 'assignment_expression',
                               'MemberExpression', 'member_expression'):
                    for s in self.TAINT_SINKS:
                        if s in node_text:
                            sink_name = s
                            break

                if not sink_name:
                    continue

                # Check if any imported identifier is referenced in this subtree
                for local_name, imp in import_map.items():
                    if local_name not in node_text:
                        continue

                    # Find the source export and verify it is tainted
                    source_exports = self.exports.get(imp.source_module, [])
                    for exp in source_exports:
                        if exp.name != imp.original_name and imp.original_name != '*':
                            continue
                        if not exp.is_tainted:
                            continue

                        # Use graph reachability for confidence scoring
                        reachable, path = self._trace_data_flow(
                            exp.file_path, file_path
                        )
                        chain = path if reachable else [exp.file_path, file_path]
                        confidence = self._calculate_confidence(
                            exp, imp, sink_name, reachable, len(chain)
                        )

                        # Determine taint type from matched sources
                        taint_type = self._infer_taint_type(exp.taint_sources)

                        self.cross_file_flows.append(CrossFileFlow(
                            source_file=exp.file_path,
                            source_export=exp.name,
                            source_line=exp.line,
                            sink_file=file_path,
                            sink_expression=sink_name,
                            sink_line=node_line,
                            import_chain=chain,
                            taint_type=taint_type,
                            confidence=confidence,
                        ))

            except Exception as e:
                logger.debug(f"[InterFileTaint] Sink detection error in {file_path}: {e}")

    # ------------------------------------------------------------------
    # Code Property Graph — Reachability analysis
    # ------------------------------------------------------------------

    def _trace_data_flow(self, source_file: str, sink_file: str) -> Tuple[bool, List[str]]:
        """
        Use the module dependency graph to determine whether there is a valid
        path from the file that *exports* tainted data to the file that
        contains the *sink*.

        Returns:
            (reachable: bool, path: list of file names along the route)
        """
        return self.module_graph.has_path(source_file, sink_file)

    def _calculate_confidence(self, export: ModuleExport, imp: ModuleImport,
                              sink_name: str, reachable: bool,
                              chain_length: int) -> float:
        """
        Compute a confidence score [0–100] based on several signals:
          - Graph reachability confirmed                → +30
          - Export is explicitly tainted                 → +25
          - Sink is a high-severity category            → +15
          - Short import chain (direct import)          → +15
          - Export is a function (higher specificity)    → +10
          - Namespace import (lower specificity)        → −10
        """
        score = 0.0

        if reachable:
            score += 30.0
        if export.is_tainted:
            score += 25.0

        high_sev_sinks = {
            'eval', 'Function', 'innerHTML', 'outerHTML',
            'document.write', 'dangerouslySetInnerHTML',
            'child_process.exec', 'child_process.execSync',
        }
        if sink_name in high_sev_sinks:
            score += 15.0
        else:
            score += 8.0

        if chain_length <= 2:
            score += 15.0
        elif chain_length <= 4:
            score += 8.0

        if export.is_function:
            score += 10.0

        if imp.original_name == '*':
            score -= 10.0

        return min(max(score, 0.0), 100.0)

    @staticmethod
    def _infer_taint_type(taint_sources: List[str]) -> TaintType:
        """Map matched source strings to a TaintType enum."""
        joined = ' '.join(taint_sources).lower()
        if any(kw in joined for kw in ('location', 'url', 'href', 'search', 'hash', 'pathname')):
            return TaintType.URL
        if any(kw in joined for kw in ('storage', 'localstorage', 'sessionstorage', 'cookie')):
            return TaintType.STORAGE
        if any(kw in joined for kw in ('document', 'dom', 'innerhtml')):
            return TaintType.DOM
        if any(kw in joined for kw in ('postmessage', 'event.data', 'message')):
            return TaintType.POSTMESSAGE
        return TaintType.USER_INPUT

    # ------------------------------------------------------------------
    # AST helper utilities (small, reusable, zero-regex)
    # ------------------------------------------------------------------

    @staticmethod
    def _node_text(node: ASTNode, content: str) -> str:
        """Get the source text of a node, falling back to content slice."""
        try:
            txt = node.text
            if txt:
                return txt
        except Exception:
            pass
        # Fallback via byte offsets or line range
        try:
            raw = node.node if hasattr(node, 'node') else node
            if hasattr(raw, 'start_byte') and hasattr(raw, 'end_byte'):
                return content[raw.start_byte:raw.end_byte]
        except Exception:
            pass
        return ''

    @staticmethod
    def _raw_type(node: ASTNode) -> str:
        """Get the raw (un-normalized) type string of a node."""
        raw = node.node if hasattr(node, 'node') else node
        t = getattr(raw, 'type', '')
        return t if isinstance(t, str) else str(t)

    def _declaration_name(self, node: ASTNode, content: str) -> Optional[str]:
        """Extract the declared name from a declaration node."""
        # Try tree-sitter field 'name'
        name_child = node.child_by_field_name('name') if hasattr(node, 'child_by_field_name') else None
        if name_child:
            return self._node_text(name_child, content).strip()

        # Also try via parser helper
        name = self.parser.get_identifier_name(node)
        if name:
            return name

        # Walk children for first identifier
        return self._first_identifier_text(node, content)

    def _first_identifier_text(self, node: ASTNode, content: str) -> Optional[str]:
        """Return text of the first Identifier child."""
        for c in (node.children if hasattr(node, 'children') else []):
            if c.type in ('Identifier', 'identifier', 'property_identifier',
                          'shorthand_property_identifier'):
                t = self._node_text(c, content).strip()
                if t:
                    return t
        return None

    def _identifier_text(self, node: ASTNode, content: str) -> Optional[str]:
        """Return text if node itself is an identifier, else first child id."""
        if node.type in ('Identifier', 'identifier', 'property_identifier',
                         'shorthand_property_identifier'):
            return self._node_text(node, content).strip() or None
        return self._first_identifier_text(node, content)

    def _variable_declarator_children(self, var_decl_node: ASTNode) -> List[ASTNode]:
        """Return VariableDeclarator children of a VariableDeclaration."""
        return [
            c for c in (var_decl_node.children if hasattr(var_decl_node, 'children') else [])
            if c.type in ('VariableDeclarator', 'variable_declarator')
        ]

    def _contains_function(self, node: ASTNode, content: str) -> bool:
        """Check if a node's subtree contains a function expression / arrow."""
        for c in (node.children if hasattr(node, 'children') else []):
            if c.type in self._FUNC_TYPES:
                return True
            if self._contains_function(c, content):
                return True
        return False

    def _extract_import_source(self, children: List[ASTNode], content: str) -> Optional[str]:
        """Extract the module source string from import statement children."""
        for c in children:
            if c.type in ('string', 'Literal', 'string_fragment', 'template_string'):
                raw = self._node_text(c, content).strip()
                # Strip surrounding quotes
                if (raw.startswith('"') and raw.endswith('"')) or \
                   (raw.startswith("'") and raw.endswith("'")):
                    return raw[1:-1]
                return raw
            # tree-sitter wraps the string in a 'string' node with a 'string_fragment' child
            for gc in (c.children if hasattr(c, 'children') else []):
                if gc.type in ('string_fragment',):
                    return self._node_text(gc, content).strip()
        return None

    def _find_require_source(self, node: ASTNode, content: str) -> Optional[str]:
        """Recursively find require('module') in a node subtree and return the module path."""
        ntype = node.type
        if ntype in ('CallExpression', 'call_expression'):
            callee = self.parser.get_callee_name(node)
            if callee == 'require':
                # Find the first string argument
                for c in (node.children if hasattr(node, 'children') else []):
                    if c.type in ('arguments', 'Arguments'):
                        return self._extract_import_source(
                            c.children if hasattr(c, 'children') else [], content
                        )
                    # Direct string child
                    src = self._extract_import_source([c], content)
                    if src:
                        return src
        # Recurse
        for c in (node.children if hasattr(node, 'children') else []):
            result = self._find_require_source(c, content)
            if result:
                return result
        return None

    def _property_key_name(self, node: ASTNode, content: str) -> Optional[str]:
        """Extract the key name from an object property / pair node."""
        if node.type in ('Property', 'pair', 'shorthand_property_identifier',
                         'shorthand_property_identifier_pattern'):
            key_child = node.child_by_field_name('key') if hasattr(node, 'child_by_field_name') else None
            if key_child:
                return self._node_text(key_child, content).strip().strip('"\'')
            return self._first_identifier_text(node, content)
        if node.type in ('Identifier', 'identifier', 'property_identifier',
                         'shorthand_property_identifier'):
            return self._node_text(node, content).strip()
        return None

    # ------------------------------------------------------------------
    # Reporting (API unchanged)
    # ------------------------------------------------------------------

    def get_report(self) -> Dict[str, Any]:
        """Generate a report of cross-file taint analysis."""
        return {
            'total_exports': sum(len(e) for e in self.exports.values()),
            'total_imports': sum(len(i) for i in self.imports.values()),
            'tainted_exports': sum(
                1 for exports in self.exports.values()
                for e in exports if e.is_tainted
            ),
            'cross_file_flows': [
                {
                    'source': f"{flow.source_file}:{flow.source_line} ({flow.source_export})",
                    'sink': f"{flow.sink_file}:{flow.sink_line} ({flow.sink_expression})",
                    'confidence': flow.confidence,
                    'import_chain': flow.import_chain,
                    'taint_type': flow.taint_type.value,
                }
                for flow in self.cross_file_flows
            ],
            'module_graph_size': len(self.module_graph),
        }

    # ------------------------------------------------------------------
    # Graph persistence (save / load)
    # ------------------------------------------------------------------

    def save_graph(self, path: str) -> None:
        """
        Serialize the dependency graph, exports, imports, and cross-file flows
        to a JSON file for later restoration.

        This avoids rebuilding the entire graph for large repos (50k+ files)
        on subsequent runs.  The format is a lightweight JSON structure that
        uses only Python standard-library types.

        Args:
            path: Filesystem path for the output JSON file.

        Raises:
            IOError: If the file cannot be written.
        """
        data: Dict[str, Any] = {
            'version': 1,
            'module_graph': {
                'adj': {k: sorted(v) for k, v in self.module_graph._adj.items()},
                'radj': {k: sorted(v) for k, v in self.module_graph._radj.items()},
            },
            'exports': {
                fp: [
                    {
                        'name': ex.name,
                        'file_path': ex.file_path,
                        'line': ex.line,
                        'is_tainted': ex.is_tainted,
                        'taint_sources': ex.taint_sources,
                        'is_function': ex.is_function,
                        'params_tainted': sorted(ex.params_tainted),
                    }
                    for ex in exports
                ]
                for fp, exports in self.exports.items()
            },
            'imports': {
                fp: [
                    {
                        'name': imp.name,
                        'source_module': imp.source_module,
                        'original_name': imp.original_name,
                        'file_path': imp.file_path,
                        'line': imp.line,
                    }
                    for imp in imps
                ]
                for fp, imps in self.imports.items()
            },
            'cross_file_flows': [
                {
                    'source_file': flow.source_file,
                    'source_export': flow.source_export,
                    'source_line': flow.source_line,
                    'sink_file': flow.sink_file,
                    'sink_expression': flow.sink_expression,
                    'sink_line': flow.sink_line,
                    'import_chain': flow.import_chain,
                    'taint_type': flow.taint_type.value,
                    'confidence': flow.confidence,
                }
                for flow in self.cross_file_flows
            ],
        }

        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2), encoding='utf-8')
        logger.info(
            f"[InterFileTaint] Graph saved to {path} "
            f"({len(self.module_graph)} nodes, "
            f"{sum(len(e) for e in self.exports.values())} exports, "
            f"{len(self.cross_file_flows)} flows)"
        )

    def load_graph(self, path: str) -> None:
        """
        Restore the dependency graph, exports, imports, and cross-file flows
        from a previously saved JSON file.

        After loading, the analyzer is in the same state as if
        ``analyze_files()`` had been called — ``get_report()``,
        ``cross_file_flows``, ``exports``, and ``imports`` are all populated.

        Args:
            path: Filesystem path to the JSON file written by ``save_graph()``.

        Raises:
            FileNotFoundError: If the path does not exist.
            ValueError: If the JSON format is unexpected.
        """
        raw = Path(path).read_text(encoding='utf-8')
        data: Dict[str, Any] = json.loads(raw)

        if data.get('version') != 1:
            raise ValueError(
                f"Unsupported graph version: {data.get('version')} "
                f"(expected 1)"
            )

        # --- Restore module graph ---
        self.module_graph = _DirectedGraph()
        adj = data.get('module_graph', {}).get('adj', {})
        for src, targets in adj.items():
            for tgt in targets:
                self.module_graph.add_edge(src, tgt)

        # --- Restore exports ---
        self.exports = defaultdict(list)
        for fp, export_list in data.get('exports', {}).items():
            for ex in export_list:
                self.exports[fp].append(ModuleExport(
                    name=ex['name'],
                    file_path=ex['file_path'],
                    line=ex['line'],
                    is_tainted=ex.get('is_tainted', False),
                    taint_sources=ex.get('taint_sources', []),
                    is_function=ex.get('is_function', False),
                    params_tainted=set(ex.get('params_tainted', [])),
                ))

        # --- Restore imports ---
        self.imports = defaultdict(list)
        for fp, import_list in data.get('imports', {}).items():
            for imp in import_list:
                self.imports[fp].append(ModuleImport(
                    name=imp['name'],
                    source_module=imp['source_module'],
                    original_name=imp['original_name'],
                    file_path=imp['file_path'],
                    line=imp['line'],
                ))

        # --- Restore cross-file flows ---
        self.cross_file_flows = []
        for flow_d in data.get('cross_file_flows', []):
            self.cross_file_flows.append(CrossFileFlow(
                source_file=flow_d['source_file'],
                source_export=flow_d['source_export'],
                source_line=flow_d['source_line'],
                sink_file=flow_d['sink_file'],
                sink_expression=flow_d['sink_expression'],
                sink_line=flow_d['sink_line'],
                import_chain=flow_d['import_chain'],
                taint_type=TaintType(flow_d['taint_type']),
                confidence=flow_d.get('confidence', 0.0),
            ))

        # Clear AST cache — it's not persisted (too large + ephemeral)
        self._ast_cache = {}

        logger.info(
            f"[InterFileTaint] Graph loaded from {path} "
            f"({len(self.module_graph)} nodes, "
            f"{sum(len(e) for e in self.exports.values())} exports, "
            f"{len(self.cross_file_flows)} flows)"
        )