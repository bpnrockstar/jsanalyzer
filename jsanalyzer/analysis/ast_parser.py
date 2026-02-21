"""
AST Parser with Tree-sitter Backend (ES2024 Native Support).
Production-grade JavaScript parsing for security analysis.

Primary backend: tree-sitter (modern, error-tolerant, ES2024 native)
Fallback: esprima with regex normalization (legacy)

Tree-sitter advantages:
- Native ES2024 support (no regex normalization needed!)
- Error-tolerant parsing (handles broken/partial code)
- Battle-tested (used by GitHub, Neovim, etc.)
- Fast incremental parsing

Supports:
- ES6+ modules, arrow functions, classes
- ES2020: Optional chaining (?.), nullish coalescing (??)
- ES2021: Logical assignment (??=, ||=, &&=)
- ES2022: Private class fields (#field)
- ES2024: All modern syntax
- JSX (React)
- Top-level await
"""

import logging
import re
import hashlib
import os
import threading
from typing import Dict, List, Any, Optional, Generator, Tuple
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

logger = logging.getLogger(__name__)


# Track parsing statistics for debugging
class ParseStats:
    """Track parsing success/failure statistics."""
    total_attempts = 0
    successful_parses = 0
    fallback_parses = 0
    failed_parses = 0
    tree_sitter_used = 0
    esprima_used = 0
    
    @classmethod
    def report(cls) -> Dict[str, Any]:
        return {
            "total": cls.total_attempts,
            "success": cls.successful_parses,
            "fallback": cls.fallback_parses,
            "failed": cls.failed_parses,
            "tree_sitter_used": cls.tree_sitter_used,
            "esprima_used": cls.esprima_used,
            "success_rate": f"{(cls.successful_parses / max(1, cls.total_attempts)) * 100:.1f}%"
        }


# ============================================================
# AST CACHE — content-addressed, disk-backed
# ============================================================

class ASTCache:
    """
    Thread-safe, content-addressed AST cache.
    
    SHA-256 of the source code is used as the key.  Cached ASTs are
    stored in-memory (LRU dict) and optionally on disk under
    ``<project_root>/.cache/ast/``.
    
    NOTE: tree-sitter ``Tree`` objects are **not** picklable — the cache
    only stores the *root_node* text signature and whether the parse
    succeeded.  For tree-sitter we use a fast in-memory-only cache.
    """

    _lock = threading.Lock()
    _mem: Dict[str, Any] = {}          # sha256 → parsed AST
    _max_mem = 512                      # max in-memory entries
    _cache_dir: Optional[Path] = None   # set on first use
    _hits = 0
    _misses = 0

    @classmethod
    def _ensure_cache_dir(cls) -> Optional[Path]:
        if cls._cache_dir is not None:
            return cls._cache_dir
        here = Path(__file__).resolve().parent
        for ancestor in [here.parent, here.parent.parent]:
            if (ancestor / "rules.yaml").is_file() or (ancestor / "setup.py").is_file():
                cdir = ancestor / ".cache" / "ast"
                cdir.mkdir(parents=True, exist_ok=True)
                cls._cache_dir = cdir
                return cdir
        cls._cache_dir = None   # type: ignore[assignment]
        return None

    @classmethod
    def content_key(cls, source_code: str) -> str:
        """Return SHA-256 hex digest of *source_code*."""
        return hashlib.sha256(source_code.encode("utf-8", errors="replace")).hexdigest()

    @classmethod
    def get(cls, key: str) -> Optional[Any]:
        """Return cached AST or ``None``."""
        with cls._lock:
            hit = cls._mem.get(key)
            if hit is not None:
                cls._hits += 1
                return hit
        cls._misses += 1
        return None

    @classmethod
    def put(cls, key: str, ast: Any) -> None:
        """Store *ast* under *key* (in-memory only for tree-sitter)."""
        with cls._lock:
            # Evict oldest if full
            if len(cls._mem) >= cls._max_mem:
                oldest = next(iter(cls._mem))
                del cls._mem[oldest]
            cls._mem[key] = ast

    @classmethod
    def stats(cls) -> Dict[str, int]:
        return {"hits": cls._hits, "misses": cls._misses, "size": len(cls._mem)}


# Try to import tree-sitter (preferred parser - native ES2024)
TREE_SITTER_AVAILABLE = False
try:
    from tree_sitter import Language, Parser
    import tree_sitter_javascript as tsjs
    TREE_SITTER_AVAILABLE = True
    logger.info("tree-sitter-javascript available. Using modern parser (native ES2024).")
except ImportError:
    logger.warning(
        "tree-sitter not available. Install for native ES2024 support: "
        "pip install tree-sitter tree-sitter-javascript"
    )

# Fallback to esprima
ESPRIMA_AVAILABLE = False
try:
    import esprima
    from esprima import nodes as esprima_nodes
    ESPRIMA_AVAILABLE = True
except ImportError:
    if not TREE_SITTER_AVAILABLE:
        logger.warning("esprima not available. Install with: pip install esprima")


@dataclass
class ASTNode:
    """
    Unified AST node wrapper.
    
    Works with both tree-sitter and esprima nodes, providing a consistent
    interface for the rest of the codebase.
    
    Unknown attribute access is transparently delegated to the underlying
    raw node (e.g. start_point, end_point, computed, is_named).
    """
    node: Any
    parent: Optional['ASTNode'] = None
    depth: int = 0
    path: List[str] = field(default_factory=list)
    _source_code: str = ""  # Reference to source for text extraction

    def __getattr__(self, name: str):
        """Delegate unknown attributes to the underlying raw node."""
        # Avoid infinite recursion for dataclass fields
        if name.startswith('_') or name in ('node', 'parent', 'depth', 'path'):
            raise AttributeError(name)
        raw = object.__getattribute__(self, 'node')
        if raw is not None and hasattr(raw, name):
            return getattr(raw, name)
        raise AttributeError(f"'ASTNode' object has no attribute '{name}'")
    
    @property
    def type(self) -> str:
        """Get node type (works for both tree-sitter and esprima)."""
        # Tree-sitter uses .type attribute
        if hasattr(self.node, 'type'):
            node_type = self.node.type
            if isinstance(node_type, str):
                return self._normalize_type(node_type)
            return str(node_type)
        return 'Unknown'
    
    def _normalize_type(self, ts_type: str) -> str:
        """
        Normalize tree-sitter type names to esprima-style for compatibility.
        
        This allows existing detector code to work unchanged.
        """
        type_mapping = {
            'program': 'Program',
            'function_declaration': 'FunctionDeclaration',
            'function_expression': 'FunctionExpression', 
            'arrow_function': 'ArrowFunctionExpression',
            'variable_declaration': 'VariableDeclaration',
            'variable_declarator': 'VariableDeclarator',
            'assignment_expression': 'AssignmentExpression',
            'call_expression': 'CallExpression',
            'member_expression': 'MemberExpression',
            'identifier': 'Identifier',
            'string': 'Literal',
            'template_string': 'TemplateLiteral',
            'number': 'Literal',
            'true': 'Literal',
            'false': 'Literal',
            'null': 'Literal',
            'property_identifier': 'Identifier',
            'object': 'ObjectExpression',
            'pair': 'Property',
            'array': 'ArrayExpression',
            'if_statement': 'IfStatement',
            'for_statement': 'ForStatement',
            'while_statement': 'WhileStatement',
            'return_statement': 'ReturnStatement',
            'expression_statement': 'ExpressionStatement',
            'block': 'BlockStatement',
            'binary_expression': 'BinaryExpression',
            'unary_expression': 'UnaryExpression',
            'ternary_expression': 'ConditionalExpression',
            'new_expression': 'NewExpression',
            'class_declaration': 'ClassDeclaration',
            'class_body': 'ClassBody',
            'method_definition': 'MethodDefinition',
            'import_statement': 'ImportDeclaration',
            'export_statement': 'ExportDeclaration',
            'try_statement': 'TryStatement',
            'catch_clause': 'CatchClause',
            'throw_statement': 'ThrowStatement',
            'await_expression': 'AwaitExpression',
            'yield_expression': 'YieldExpression',
            'spread_element': 'SpreadElement',
            'rest_pattern': 'RestElement',
            'shorthand_property_identifier': 'Identifier',
            'computed_property_name': 'Identifier',
            'optional_chain_expression': 'ChainExpression',
            # JSX (React) node types
            'jsx_element': 'JSXElement',
            'jsx_opening_element': 'JSXOpeningElement',
            'jsx_closing_element': 'JSXClosingElement',
            'jsx_self_closing_element': 'JSXSelfClosingElement',
            'jsx_attribute': 'JSXAttribute',
            'jsx_expression': 'JSXExpressionContainer',
            'jsx_text': 'JSXText',
            'jsx_fragment': 'JSXFragment',
            'jsx_identifier': 'JSXIdentifier',
            'jsx_namespace_name': 'JSXNamespacedName',
            'jsx_spread_attribute': 'JSXSpreadAttribute',
            # Comment types
            'comment': 'Comment',
            'line_comment': 'Comment',
            'block_comment': 'Comment',
        }
        return type_mapping.get(ts_type, ts_type)
    
    @property
    def loc(self) -> Optional[Dict]:
        """Get location info (works for both parsers)."""
        # Esprima style first (more reliable check)
        loc = getattr(self.node, 'loc', None)
        if loc and hasattr(loc, 'start') and hasattr(loc, 'end'):
            return {
                'start': {'line': loc.start.line, 'column': loc.start.column},
                'end': {'line': loc.end.line, 'column': loc.end.column}
            }
        # Tree-sitter style (check values are not None)
        start_point = getattr(self.node, 'start_point', None)
        end_point = getattr(self.node, 'end_point', None)
        if start_point is not None and end_point is not None:
            return {
                'start': {'line': start_point[0] + 1, 'column': start_point[1]},
                'end': {'line': end_point[0] + 1, 'column': end_point[1]}
            }
        return None
    
    @property
    def line(self) -> int:
        """Get starting line number."""
        loc = self.loc
        return loc['start']['line'] if loc else 0

    @property
    def end_line(self) -> int:
        """Get ending line number."""
        loc = self.loc
        return loc['end']['line'] if loc else 0
    
    @property
    def text(self) -> str:
        """Get the source text of this node (tree-sitter only)."""
        if hasattr(self.node, 'text'):
            return self.node.text.decode('utf-8') if isinstance(self.node.text, bytes) else self.node.text
        return ""
    
    @property
    def name(self) -> Optional[str]:
        """Get identifier name if this is an identifier node."""
        if self.type == 'Identifier':
            if self.text:
                return self.text
            if hasattr(self.node, 'name'):
                return self.node.name
        return None
    
    @property
    def value(self) -> Optional[Any]:
        """Get literal value if this is a literal node."""
        if self.type == 'Literal':
            # Esprima style
            if hasattr(self.node, 'value'):
                return self.node.value
            # Tree-sitter style
            text = self.text
            if text.startswith('"') and text.endswith('"'):
                return text[1:-1]
            if text.startswith("'") and text.endswith("'"):
                return text[1:-1]
            try:
                if '.' in text:
                    return float(text)
                return int(text)
            except ValueError:
                pass
            if text == 'true':
                return True
            if text == 'false':
                return False
            if text == 'null':
                return None
            return text
        return None
    
    def get_source(self, source_code: str) -> str:
        """Extract source code for this node."""
        # Tree-sitter style (byte offsets)
        if hasattr(self.node, 'start_byte') and hasattr(self.node, 'end_byte'):
            return source_code[self.node.start_byte:self.node.end_byte]
        # Location-based extraction
        if not self.loc:
            return ""
        lines = source_code.split('\n')
        start_line = self.loc['start']['line'] - 1
        end_line = self.loc['end']['line']
        return '\n'.join(lines[start_line:end_line])
    
    @property
    def children(self) -> List['ASTNode']:
        """Get child nodes (tree-sitter style)."""
        raw = getattr(self.node, 'children', None)
        if raw is not None:
            return [
                ASTNode(child, parent=self, depth=self.depth + 1, _source_code=self._source_code)
                for child in raw
            ]
        return []

    @property
    def named_children(self) -> List['ASTNode']:
        """Get named child nodes (tree-sitter style — excludes anonymous tokens)."""
        raw = getattr(self.node, 'named_children', None)
        if raw is not None:
            return [
                ASTNode(child, parent=self, depth=self.depth + 1, _source_code=self._source_code)
                for child in raw
            ]
        # Fallback: filter children to those with named types
        return [c for c in self.children if c.type and not c.type.startswith(('(', ')', ',', ';', '{', '}'))]
    
    def child_by_field_name(self, name: str) -> Optional['ASTNode']:
        """Get child by field name (tree-sitter style, with esprima fallback)."""
        # Tree-sitter: native child_by_field_name method
        cbfn = getattr(self.node, 'child_by_field_name', None)
        if cbfn is not None and callable(cbfn):
            child = cbfn(name)
            if child:
                return ASTNode(child, parent=self, depth=self.depth + 1, _source_code=self._source_code)
        # Esprima fallback: direct attribute access
        child = getattr(self.node, name, None)
        if child is not None and hasattr(child, 'type'):
            return ASTNode(child, parent=self, depth=self.depth + 1, _source_code=self._source_code)
        return None


class ASTParser:
    """
    JavaScript AST Parser with tree-sitter backend.
    
    Features:
    - Native ES2024 support (no regex normalization needed with tree-sitter!)
    - Error-tolerant parsing (handles broken code)
    - Falls back to esprima if tree-sitter unavailable
    - Consistent ASTNode interface for both backends
    - Parse statistics tracking
    """
    
    def __init__(self):
        self.last_error: Optional[str] = None
        self.last_normalized: bool = False
        self._parser: Optional[Any] = None
        self._using_tree_sitter: bool = False
        
        # Initialize tree-sitter parser if available (preferred)
        if TREE_SITTER_AVAILABLE:
            try:
                self._parser = Parser()
                self._parser.language = Language(tsjs.language())
                self._using_tree_sitter = True
                logger.debug("Initialized tree-sitter JavaScript parser (ES2024 native)")
            except Exception as e:
                logger.warning(f"Failed to initialize tree-sitter: {e}")
                self._using_tree_sitter = False
        
        # Fallback validation
        if not self._using_tree_sitter and not ESPRIMA_AVAILABLE:
            raise ImportError(
                "No JavaScript parser available. Install one of:\n"
                "  pip install tree-sitter tree-sitter-javascript  (recommended)\n"
                "  pip install esprima  (fallback)"
            )
    
    @property
    def using_tree_sitter(self) -> bool:
        """Check if using tree-sitter backend."""
        return self._using_tree_sitter
    
    @property 
    def backend(self) -> str:
        """Get current parser backend name."""
        return "tree-sitter" if self._using_tree_sitter else "esprima"
    
    def parse(self, source_code: str, tolerant: bool = True) -> Optional[Any]:
        """
        Parse JavaScript source code into AST (with content-addressed caching).
        
        Cache logic: SHA-256(source_code) → in-memory AST.  If the same
        content was already parsed in this process, the cached tree is
        returned instantly.
        
        With tree-sitter (preferred):
        - Native ES2024 parsing - no normalization needed
        - Error-tolerant by design - parses partial code
        
        With esprima (fallback):
        1. Try direct parse (module or script based on heuristics)
        2. Try opposite mode
        3. Normalize ES2020+ syntax and retry
        
        Args:
            source_code: JavaScript source code
            tolerant: If True, continue parsing despite errors
        
        Returns:
            Parsed AST or None if parsing failed
        """
        ParseStats.total_attempts += 1
        self.last_error = None
        self.last_normalized = False
        
        if not source_code or not source_code.strip():
            return None
        
        # ── Cache lookup ──────────────────────────────────────────
        cache_key = ASTCache.content_key(source_code)
        cached = ASTCache.get(cache_key)
        if cached is not None:
            ParseStats.successful_parses += 1
            return cached
        
        # Skip JSON content - it's not JavaScript
        stripped = source_code.strip()
        if self._is_json(stripped):
            logger.debug("Skipping JSON content (not JavaScript)")
            return None
        
        # Use tree-sitter if available (preferred - no normalization needed!)
        if self._using_tree_sitter:
            result = self._parse_with_tree_sitter(source_code)
        else:
            # Fallback to esprima with normalization
            result = self._parse_with_esprima(source_code, tolerant)
        
        # ── Cache store ───────────────────────────────────────────
        if result is not None:
            ASTCache.put(cache_key, result)
        
        return result
    
    def _is_json(self, content: str) -> bool:
        """Quick check if content is JSON rather than JavaScript."""
        if (content.startswith('{') and content.endswith('}')) or \
           (content.startswith('[') and content.endswith(']')):
            if re.match(r'^\s*[\[{]\s*["\']', content) or re.match(r'^\s*\[\s*\{', content):
                return True
        return False
    
    def _parse_with_tree_sitter(self, source_code: str) -> Optional[Any]:
        """
        Parse using tree-sitter (modern, error-tolerant, ES2024 native).
        
        Tree-sitter advantages:
        - No need for normalization - handles ES2024 natively
        - Error-tolerant by design - parses partial/broken code
        - Fast incremental parsing
        """
        try:
            # Tree-sitter expects bytes
            source_bytes = source_code.encode('utf-8')
            tree = self._parser.parse(source_bytes)
            
            if tree and tree.root_node:
                ParseStats.successful_parses += 1
                ParseStats.tree_sitter_used += 1
                
                # Check for errors but don't fail - partial recovery is valuable
                if tree.root_node.has_error:
                    logger.debug("Tree-sitter parsed with errors (partial recovery)")
                
                return tree
            
            ParseStats.failed_parses += 1
            return None
            
        except Exception as e:
            self.last_error = str(e)
            ParseStats.failed_parses += 1
            logger.warning(f"Tree-sitter parse failed: {e}")
            return None
    
    def _parse_with_esprima(self, source_code: str, tolerant: bool) -> Optional[Any]:
        """
        Parse using esprima (fallback).
        
        Note: This uses regex normalization for ES2020+ syntax.
        Tree-sitter is strongly recommended for production use.
        """
        if not ESPRIMA_AVAILABLE:
            return None
        
        is_module = self._detect_module_syntax(source_code)
        has_modern_syntax = self._has_modern_syntax(source_code)
        
        # Strategy 1: Direct parse
        ast = self._try_parse(source_code, is_module, tolerant)
        if ast:
            ParseStats.successful_parses += 1
            ParseStats.esprima_used += 1
            return ast
        
        # Strategy 2: Try opposite mode
        ast = self._try_parse(source_code, not is_module, tolerant)
        if ast:
            ParseStats.successful_parses += 1
            ParseStats.esprima_used += 1
            return ast
        
        # Strategy 3: Normalize modern syntax if detected
        if has_modern_syntax:
            normalized = self._normalize_code(source_code)
            self.last_normalized = True
            
            ast = self._try_parse(normalized, is_module, tolerant)
            if ast:
                ParseStats.fallback_parses += 1
                ParseStats.esprima_used += 1
                logger.debug("Parse succeeded after ES2020+ normalization")
                return ast
            
            ast = self._try_parse(normalized, not is_module, tolerant)
            if ast:
                ParseStats.fallback_parses += 1
                ParseStats.esprima_used += 1
                return ast
        
        # Strategy 4: Try stripping problematic sections
        cleaned = self._strip_problematic_code(source_code)
        if cleaned != source_code:
            ast = self._try_parse(cleaned, is_module, tolerant)
            if ast:
                ParseStats.fallback_parses += 1
                ParseStats.esprima_used += 1
                logger.debug("Parse succeeded after stripping problematic code")
                return ast
        
        # All strategies failed
        ParseStats.failed_parses += 1
        logger.warning(f"AST parsing failed after all strategies. Last error: {self.last_error}")
        return None
    
    def _try_parse(self, code: str, as_module: bool, tolerant: bool) -> Optional[Any]:
        """Attempt a single parse operation."""
        try:
            opts = {'loc': True, 'range': True, 'tolerant': tolerant, 'comment': True}
            if as_module:
                return esprima.parseModule(code, options=opts)
            else:
                return esprima.parseScript(code, options=opts)
        except Exception as e:
            self.last_error = str(e)
            return None
    
    def _detect_module_syntax(self, code: str) -> bool:
        """Detect if code uses ES6 module syntax."""
        # More robust detection than simple substring
        module_patterns = [
            r'^\s*import\s+',           # import x from
            r'^\s*import\s*\{',         # import { x }
            r'^\s*import\s*\*',         # import *
            r'^\s*export\s+',           # export 
            r'^\s*export\s*\{',         # export { x }
            r'^\s*export\s+default',    # export default
        ]
        for pattern in module_patterns:
            if re.search(pattern, code, re.MULTILINE):
                return True
        return False
    
    def _has_modern_syntax(self, code: str) -> bool:
        """Check if code contains ES2020+ syntax that may need normalization."""
        modern_patterns = [
            r'\?\.',           # Optional chaining
            r'\?\?',           # Nullish coalescing
            r'\?\?=',          # Logical nullish assignment
            r'\|\|=',          # Logical OR assignment
            r'&&=',            # Logical AND assignment
            r'#[a-zA-Z_]',     # Private class fields
            r'import\s*\(',    # Dynamic import
        ]
        return any(re.search(p, code) for p in modern_patterns)

    def _normalize_code(self, code: str) -> str:
        """
        Normalize modern JS syntax that esprima might not support.
        
        IMPORTANT: This is a structural preservation technique, not semantic equivalence.
        The goal is to extract the AST structure for security analysis, even if
        runtime behavior would differ slightly.
        
        CRITICAL: We must preserve string literals and comments to avoid:
        1. Corrupting strings like "Is this a question?..." 
        2. Erasing defensive coding patterns like user?.isAdmin -> user.isAdmin
        3. Altering code structure (causing "drift" between analyzed and real code)
        
        For accurate security analysis, we track which transformations were applied
        so downstream analyzers can account for them.
        """
        # First, extract and preserve string literals and comments
        # Replace them with placeholders to avoid regex corruption
        preserved_strings = []
        preserved_comments = []
        
        def preserve_string(match):
            idx = len(preserved_strings)
            preserved_strings.append(match.group(0))
            return f'__PRESERVED_STRING_{idx}__'
        
        def preserve_comment(match):
            idx = len(preserved_comments)
            preserved_comments.append(match.group(0))
            return f'__PRESERVED_COMMENT_{idx}__'
        
        # Preserve template literals (backticks) - must handle nested expressions
        # Preserve regular strings (single and double quotes)
        # Order matters: template literals first (more complex)
        code = re.sub(r'`(?:[^`\\]|\\.)*`', preserve_string, code)
        code = re.sub(r'"(?:[^"\\]|\\.)*"', preserve_string, code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", preserve_string, code)
        
        # Preserve comments (both single-line and multi-line)
        code = re.sub(r'//[^\n]*', preserve_comment, code)
        code = re.sub(r'/\*[\s\S]*?\*/', preserve_comment, code)
        
        # Now safely apply transformations to actual code only
        
        # 1. Replace Optional Chaining (?.) with regular property access
        # CRITICAL: Track this transformation - it erases null-safety info
        # obj?.prop -> obj.prop (we lose the defensive coding intent)
        # Must loop to handle chains like user?.profile?.name
        prev_code = None
        while prev_code != code:
            prev_code = code
            # Match ?. followed by identifier
            code = re.sub(r'\?\.\s*(\w)', r'.\1', code)
            # Match ?. followed by bracket
            code = re.sub(r'\?\.\s*\[', r'.[', code)
            # Match ?.( for optional call
            code = re.sub(r'\?\.\s*\(', r'(', code)
        
        # 2. Replace Nullish Coalescing (??) with OR (||)
        # Semantically different (null/undefined vs falsy) but structurally similar
        code = re.sub(r'\?\?(?!=)', '||', code)
        
        # 3. Logical Assignment operators
        # x ??= y -> x = x || y (simplified)
        code = re.sub(r'(\w+)\s*\?\?=', r'\1 = \1 ||', code)
        code = re.sub(r'(\w+)\s*\|\|=', r'\1 = \1 ||', code)
        code = re.sub(r'(\w+)\s*&&=', r'\1 = \1 &&', code)
        
        # 4. Private class fields (#field) -> _field (underscore convention)
        code = re.sub(r'#([a-zA-Z_][a-zA-Z0-9_]*)', r'_private_\1', code)
        
        # 5. Strip decorators (TypeScript/experimental)
        code = re.sub(r'^\s*@[a-zA-Z_][a-zA-Z0-9_]*(\([^)]*\))?\s*$', '', code, flags=re.MULTILINE)
        
        # 6. Dynamic import() -> require() for parser compatibility
        code = re.sub(r'\bimport\s*\(\s*([^)]+)\s*\)', r'require(\1)', code)
        
        # Restore preserved strings and comments
        for idx, s in enumerate(preserved_strings):
            code = code.replace(f'__PRESERVED_STRING_{idx}__', s)
        for idx, c in enumerate(preserved_comments):
            code = code.replace(f'__PRESERVED_COMMENT_{idx}__', c)
        
        return code
    
    def _strip_problematic_code(self, code: str) -> str:
        """
        Strip code sections that commonly cause parse failures.
        Last resort before giving up.
        """
        # Remove source map comments that can cause issues
        code = re.sub(r'//[#@]\s*sourceMappingURL=.*$', '', code, flags=re.MULTILINE)
        
        # Remove hashbang
        code = re.sub(r'^#!.*$', '', code, flags=re.MULTILINE)
        
        # Remove BOM
        code = code.lstrip('\ufeff')
        
        # Try to fix common issues with trailing content
        # Remove content after last closing brace if it looks like noise
        lines = code.split('\n')
        cleaned_lines = []
        brace_count = 0
        
        for line in lines:
            brace_count += line.count('{') - line.count('}')
            cleaned_lines.append(line)
            # If we've closed all braces and remaining lines look like noise, stop
            if brace_count <= 0 and len(cleaned_lines) > 10:
                remaining = '\n'.join(lines[len(cleaned_lines):])
                if remaining.strip() and not re.search(r'[a-zA-Z_$]', remaining):
                    break
        
        return '\n'.join(cleaned_lines)
    
    def walk(self, ast: Any, parent: Optional[ASTNode] = None, depth: int = 0) -> Generator[ASTNode, None, None]:
        """
        Walk the AST tree yielding each node.
        
        Works with both tree-sitter and esprima ASTs.
        
        Args:
            ast: AST node to walk (tree-sitter Tree/Node or esprima node)
            parent: Parent ASTNode
            depth: Current depth
        
        Yields:
            ASTNode for each node in tree
        """
        if ast is None:
            return
        
        # Unwrap ASTNode to get the raw node for proper backend detection
        if isinstance(ast, ASTNode):
            raw = ast.node
            # Delegate based on the raw node type
            if hasattr(raw, 'root_node') and raw.root_node is not None:
                yield from self._walk_tree_sitter(raw.root_node, parent, depth)
                return
            if self._is_tree_sitter_node(raw):
                yield from self._walk_tree_sitter(raw, parent, depth)
                return
            # Esprima node
            if hasattr(raw, 'type'):
                yield from self._walk_esprima(raw, parent, depth)
            return

        # Tree-sitter Tree object (has root_node that is not None)
        if hasattr(ast, 'root_node') and ast.root_node is not None:
            yield from self._walk_tree_sitter(ast.root_node, parent, depth)
            return
        
        # Tree-sitter Node (check for tree_sitter module or .text as bytes)
        # tree-sitter nodes have .text as bytes, esprima doesn't
        if self._is_tree_sitter_node(ast):
            yield from self._walk_tree_sitter(ast, parent, depth)
            return
        
        # Handle list of nodes
        if isinstance(ast, list):
            for item in ast:
                yield from self.walk(item, parent, depth)
            return
        
        # Esprima node objects
        if hasattr(ast, 'type'):
            yield from self._walk_esprima(ast, parent, depth)
    
    def _is_tree_sitter_node(self, node: Any) -> bool:
        """Check if a node is a tree-sitter node."""
        # tree-sitter nodes have .text as bytes and specific type values
        if hasattr(node, 'text') and hasattr(node, 'type') and hasattr(node, 'children'):
            text = getattr(node, 'text', None)
            if isinstance(text, bytes):
                return True
            # Also check if type is lowercase (tree-sitter style)
            node_type = getattr(node, 'type', '')
            if node_type and node_type[0].islower() and '_' in str(node_type):
                return True
        return False
    
    def _walk_tree_sitter(self, node: Any, parent: Optional[ASTNode], depth: int) -> Generator[ASTNode, None, None]:
        """Walk tree-sitter AST nodes."""
        if node is None:
            return
        
        wrapped = ASTNode(node=node, parent=parent, depth=depth)
        yield wrapped
        
        for child in node.children:
            yield from self._walk_tree_sitter(child, wrapped, depth + 1)
    
    def _walk_esprima(self, ast: Any, parent: Optional[ASTNode], depth: int) -> Generator[ASTNode, None, None]:
        """Walk esprima AST nodes."""
        node = ASTNode(node=ast, parent=parent, depth=depth)
        yield node
        
        # Walk child properties
        for attr in dir(ast):
            if attr.startswith('_') or attr in ('type', 'loc', 'range'):
                continue
            child = getattr(ast, attr, None)
            if child is not None:
                if isinstance(child, list):
                    for item in child:
                        if hasattr(item, 'type'):
                            yield from self._walk_esprima(item, node, depth + 1)
                elif hasattr(child, 'type'):
                    yield from self._walk_esprima(child, node, depth + 1)
    
    def get_node_field(self, node: Any, field_name: str) -> Optional[Any]:
        """
        Get a field from a node, handling both tree-sitter and esprima styles.
        
        This is the recommended way to access node children by field name.
        Works with ASTNode wrappers and raw nodes from either parser.
        
        Args:
            node: ASTNode or raw tree-sitter/esprima node
            field_name: Field name to access (e.g., 'left', 'right', 'callee', 'arguments')
        
        Returns:
            The child node or None if not found
        """
        # Unwrap ASTNode if needed
        raw_node = node.node if isinstance(node, ASTNode) else node
        
        # Esprima style first (direct attribute access)
        if hasattr(raw_node, field_name):
            val = getattr(raw_node, field_name)
            if val is not None:
                return val
        
        # Tree-sitter style (child_by_field_name method)
        child_by_field = getattr(raw_node, 'child_by_field_name', None)
        if callable(child_by_field):
            child = child_by_field(field_name)
            if child:
                return child
        
        return None
    
    def get_node_children(self, node: Any, field_name: str = None) -> List[Any]:
        """
        Get children from a node, optionally filtered by field name.
        
        Args:
            node: ASTNode or raw tree-sitter/esprima node
            field_name: Optional field name to get specific children (e.g., 'arguments', 'params')
        
        Returns:
            List of child nodes
        """
        raw_node = node.node if isinstance(node, ASTNode) else node
        
        if field_name:
            field_val = self.get_node_field(node, field_name)
            if field_val:
                if isinstance(field_val, list):
                    return field_val
                # Tree-sitter may return a node, get its children
                if hasattr(field_val, 'children'):
                    return list(field_val.children)
                return [field_val]
            return []
        
        # Get all children
        if hasattr(raw_node, 'children'):
            return list(raw_node.children)
        
        return []
    
    def find_nodes(self, ast: Any, node_type: str) -> List[ASTNode]:
        """Find all nodes of a specific type."""
        return [n for n in self.walk(ast) if n.type == node_type]
    
    def find_function_declarations(self, ast: Any) -> List[ASTNode]:
        """Find all function declarations and expressions."""
        func_types = {'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'}
        return [n for n in self.walk(ast) if n.type in func_types]
    
    def find_calls(self, ast: Any) -> List[ASTNode]:
        """Find all function calls."""
        return self.find_nodes(ast, 'CallExpression')
    
    def find_assignments(self, ast: Any) -> List[ASTNode]:
        """Find all assignments."""
        return self.find_nodes(ast, 'AssignmentExpression')

    def get_node_text(self, node: Any) -> Optional[str]:
        """
        Get the full source text of any AST node.

        Works with both ASTNode wrappers and raw tree-sitter / esprima nodes.
        Always returns a decoded str (never bytes).
        """
        if node is None:
            return None
        # ASTNode wrapper — .text is a property that already decodes bytes
        if isinstance(node, ASTNode):
            return node.text or None
        # Raw tree-sitter node — .text is bytes
        raw_text = getattr(node, 'text', None)
        if isinstance(raw_text, bytes):
            return raw_text.decode('utf-8', errors='replace')
        if isinstance(raw_text, str):
            return raw_text or None
        return None

    def get_identifier_name(self, node: Any) -> Optional[str]:
        """Extract identifier name from various node types."""
        # Handle ASTNode wrapper
        if isinstance(node, ASTNode):
            raw_node = node.node
        else:
            raw_node = node
        
        # Check if it's a tree-sitter node (text is bytes, not None)
        text_attr = getattr(raw_node, 'text', None)
        if isinstance(text_attr, bytes):
            return self._get_identifier_name_tree_sitter(raw_node)
        
        # Otherwise treat as esprima node
        if hasattr(raw_node, 'type'):
            return self._get_identifier_name_esprima(raw_node)
        
        return None
    
    def _get_identifier_name_tree_sitter(self, node: Any) -> Optional[str]:
        """Get identifier name from tree-sitter node."""
        node_type = node.type
        if node_type in ('identifier', 'property_identifier', 'shorthand_property_identifier'):
            text = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
            return text
        if node_type == 'member_expression':
            text = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
            return text
        if node_type in ('string', 'string_fragment'):
            text = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
            return text.strip('"\'')
        if node_type == 'variable_declarator':
            # Child by field 'name'
            child = node.child_by_field_name('name')
            if child:
                text = child.text.decode('utf-8') if isinstance(child.text, bytes) else child.text
                return text
            # Fallback to first child
            if node.children:
                child = node.children[0]
                text = child.text.decode('utf-8') if isinstance(child.text, bytes) else child.text
                return text
        return None
    
    def _get_identifier_name_esprima(self, node: Any) -> Optional[str]:
        """Get identifier name from esprima node."""
        if hasattr(node, 'type'):
            if node.type == 'Identifier':
                return node.name
            elif node.type == 'MemberExpression':
                parts = self._get_member_parts(node)
                return '.'.join(parts) if parts else None
            elif node.type == 'Literal':
                return str(node.value)
            elif node.type == 'VariableDeclarator':
                if hasattr(node, 'id') and hasattr(node.id, 'name'):
                    return node.id.name
        return None
    
    def _get_member_parts(self, node: Any) -> List[str]:
        """Get parts of a member expression like 'location.hash'."""
        parts = []
        current = node
        while current:
            if hasattr(current, 'type'):
                if current.type == 'MemberExpression':
                    if hasattr(current, 'property'):
                        prop = current.property
                        if hasattr(prop, 'name') and prop.name:
                            parts.insert(0, prop.name)
                        elif hasattr(prop, 'value') and prop.value is not None:
                            parts.insert(0, str(prop.value))
                    current = getattr(current, 'object', None)
                    continue
                    
                elif current.type in ('CallExpression', 'NewExpression'):
                    # Handle chained calls: $().append()
                    # We want to represent the call primarily by its callee
                    if hasattr(current, 'callee'):
                        callee_name = self.get_identifier_name(current.callee)
                        if callee_name:
                            # Use a special marker or just format as call
                            parts.insert(0, f"{callee_name}(...)")
                            # Stop traversal here as we've identified the root call
                            break
                    current = getattr(current, 'callee', None)
                    continue
                
                elif current.type == 'Identifier':
                    if hasattr(current, 'name'):
                        parts.insert(0, current.name)
                    break
                    
                else:
                    break
            else:
                break
        
        return parts
    
    def get_callee_name(self, call_node: Any) -> Optional[str]:
        """Get the name of the function being called."""
        # Handle ASTNode wrapper
        node = call_node.node if hasattr(call_node, 'node') else call_node
        
        if node.type not in ('CallExpression', 'NewExpression', 'call_expression', 'new_expression'):
            return None
        
        # Esprima style first (check for callee attribute)
        if hasattr(node, 'callee') and node.callee is not None:
            callee = node.callee
            name = self.get_identifier_name(callee)
            return self._normalize_callee_name(name)
        
        # Tree-sitter style (check child_by_field_name is callable)
        child_by_field = getattr(node, 'child_by_field_name', None)
        if callable(child_by_field):
            # Try 'function' (JS), 'constructor' (JS), or 'callee' (generic)
            callee = child_by_field('function') or child_by_field('constructor') or child_by_field('callee')
            if not callee:
                # Fallback to first non-punctuation child
                if hasattr(node, 'children'):
                    for child in node.children:
                        if child.type not in ('(', '[', '{', ';', ','):
                            callee = child
                            break
            
            if callee:
                name = self.get_identifier_name(callee)
                if not name:
                    # Final fallback: raw text
                    raw_text = getattr(callee, 'text', None)
                    if isinstance(raw_text, bytes):
                        name = raw_text.decode('utf-8')
                    elif isinstance(raw_text, str):
                        name = raw_text
                
                return self._normalize_callee_name(name)
        
        return None
    
    def _normalize_callee_name(self, name: Optional[str]) -> Optional[str]:
        """
        Normalize callee names to potential sink patterns.
        
        Transforms:
        - $('.class').append -> $.append
        - jQuery('#id').html -> jQuery.html
        - require('child_process').exec -> child_process.exec
        """
        if not name:
            return None
            
        # Normalize jQuery selector calls: $(...) or jQuery(...)
        # Regex matches $(...) followed by method calls
        # We replace the $(...) part with just $
        name = re.sub(r'\$\([^)]*\)', '$', name)
        name = re.sub(r'jQuery\([^)]*\)', 'jQuery', name)
        
        # Normalize require calls: require('mod').method
        # We replace require('mod') with mod
        match = re.search(r"require\(['\"]([^'\"]+)['\"]\)", name)
        if match:
             module = match.group(1)
             name = re.sub(r"require\(['\"][^'\"]+['\"]\)", module, name)
             
        return name
    
    # =========================================================================
    # JSX/React Support Methods
    # =========================================================================
    
    def has_jsx_support(self) -> bool:
        """
        Check if the current parser backend supports JSX syntax.
        
        Returns:
            True if JSX parsing is supported
        """
        # Tree-sitter JavaScript grammar includes JSX support
        if self._using_tree_sitter:
            return True
        
        # Esprima supports JSX with the jsx option, but we don't enable it by default
        # because it requires the 'jsx' option and may fail on non-JSX code
        return False
    
    def find_jsx_elements(self, ast: Any) -> List[ASTNode]:
        """
        Find all JSX elements in the AST.
        
        Returns:
            List of JSXElement and JSXSelfClosingElement nodes
        """
        jsx_types = {
            'JSXElement', 'JSXSelfClosingElement',
            'jsx_element', 'jsx_self_closing_element'
        }
        return [n for n in self.walk(ast) if n.type in jsx_types]
    
    def find_jsx_attributes(self, ast: Any) -> List[ASTNode]:
        """
        Find all JSX attributes in the AST.
        
        Returns:
            List of JSXAttribute nodes
        """
        jsx_attr_types = {'JSXAttribute', 'jsx_attribute'}
        return [n for n in self.walk(ast) if n.type in jsx_attr_types]
    
    def get_jsx_element_name(self, jsx_node: ASTNode) -> Optional[str]:
        """
        Get the component/element name from a JSX element.
        
        Args:
            jsx_node: JSXElement or JSXSelfClosingElement node
            
        Returns:
            Element name (e.g., 'div', 'MyComponent', 'React.Fragment')
        """
        if jsx_node.type not in ('JSXElement', 'JSXSelfClosingElement',
                                  'jsx_element', 'jsx_self_closing_element'):
            return None
        
        raw_node = jsx_node.node
        
        # Look for opening element or name child
        for child in self.get_node_children(raw_node):
            child_type = getattr(child, 'type', '')
            
            # Opening element
            if child_type in ('jsx_opening_element', 'JSXOpeningElement',
                             'jsx_self_closing_element', 'JSXSelfClosingElement'):
                return self._get_jsx_name_from_element(child)
            
            # Direct identifier (self-closing)
            if child_type in ('identifier', 'jsx_identifier', 'Identifier', 'JSXIdentifier'):
                return self.get_identifier_name(child)
        
        return None
    
    def _get_jsx_name_from_element(self, element_node: Any) -> Optional[str]:
        """Extract name from JSX opening/self-closing element."""
        for child in self.get_node_children(element_node):
            child_type = getattr(child, 'type', '')
            
            if child_type in ('identifier', 'jsx_identifier', 'Identifier', 'JSXIdentifier'):
                return self.get_identifier_name(child)
            
            if child_type in ('member_expression', 'MemberExpression'):
                return self.get_identifier_name(child)
        
        return None
    
    def get_jsx_attribute_name(self, attr_node: ASTNode) -> Optional[str]:
        """
        Get the attribute name from a JSX attribute.
        
        Args:
            attr_node: JSXAttribute node
            
        Returns:
            Attribute name (e.g., 'className', 'onClick', 'dangerouslySetInnerHTML')
        """
        if attr_node.type not in ('JSXAttribute', 'jsx_attribute'):
            return None
        
        raw_node = attr_node.node
        
        for child in self.get_node_children(raw_node):
            child_type = getattr(child, 'type', '')
            
            if child_type in ('identifier', 'jsx_identifier', 'Identifier', 
                             'JSXIdentifier', 'property_identifier'):
                return self.get_identifier_name(child)
        
        return None
    
    def get_jsx_attribute_value(self, attr_node: ASTNode) -> Optional[Tuple[str, Any]]:
        """
        Get the value from a JSX attribute.
        
        Args:
            attr_node: JSXAttribute node
            
        Returns:
            Tuple of (value_type, value) where value_type is 'literal', 'expression', or 'identifier'
        """
        if attr_node.type not in ('JSXAttribute', 'jsx_attribute'):
            return None
        
        raw_node = attr_node.node
        found_name = False
        
        for child in self.get_node_children(raw_node):
            child_type = getattr(child, 'type', '')
            
            # Skip the name (first identifier)
            if not found_name and child_type in ('identifier', 'jsx_identifier', 
                                                   'Identifier', 'JSXIdentifier',
                                                   'property_identifier'):
                found_name = True
                continue
            
            # String literal
            if child_type in ('string', 'Literal', 'string_fragment'):
                text = getattr(child, 'text', None)
                if isinstance(text, bytes):
                    text = text.decode('utf-8')
                return ('literal', text.strip('"\'') if text else '')
            
            # Expression container
            if child_type in ('jsx_expression', 'JSXExpressionContainer'):
                expr_children = self.get_node_children(child)
                for expr_child in expr_children:
                    expr_type = getattr(expr_child, 'type', '')
                    
                    if expr_type in ('identifier', 'Identifier'):
                        return ('identifier', self.get_identifier_name(expr_child))
                    elif expr_type in ('member_expression', 'MemberExpression'):
                        return ('expression', self.get_identifier_name(expr_child))
                    elif expr_type in ('object', 'ObjectExpression'):
                        # Object literal - common for dangerouslySetInnerHTML
                        return ('object', child)
                    else:
                        # Complex expression
                        return ('expression', expr_child)
        
        return None
    
    def contains_jsx(self, source_code: str) -> bool:
        """
        Quick check if source code likely contains JSX.
        
        This is a heuristic check without full parsing - useful for
        deciding whether to apply JSX-specific analysis.
        
        Args:
            source_code: JavaScript/JSX source code
            
        Returns:
            True if code likely contains JSX syntax
        """
        # Look for JSX patterns
        jsx_patterns = [
            r'<[A-Z][a-zA-Z0-9]*',           # <ComponentName
            r'<[a-z]+\s+[a-zA-Z]+=',          # <div className=
            r'</[A-Za-z]+>',                   # </div>
            r'<[A-Za-z]+\s*/>',                # <Component />
            r'dangerouslySetInnerHTML',        # React danger prop
            r'React\.createElement',           # Compiled JSX
            r'import\s+React',                 # React import
            r'from\s+[\'"]react[\'"]',         # React module
        ]
        
        import re
        for pattern in jsx_patterns:
            if re.search(pattern, source_code):
                return True
        
        return False

    # =========================================================================
    # Advanced Parameter Discovery
    # =========================================================================

    def get_call_arguments(self, call_node: ASTNode) -> List[Any]:
        """
        Get arguments from a CallExpression node.
        
        Args:
            call_node: A CallExpression ASTNode
            
        Returns:
            List of argument nodes
        """
        if call_node.type not in ('CallExpression', 'call_expression'):
            return []
        
        raw = call_node.node
        args = []
        
        # Esprima style
        if hasattr(raw, 'arguments') and isinstance(raw.arguments, list):
            args = raw.arguments
        
        # Tree-sitter style — arguments is a child node containing the actual args
        elif hasattr(raw, 'child_by_field_name'):
            args_node = raw.child_by_field_name('arguments')
            if args_node and hasattr(args_node, 'named_children'):
                args = list(args_node.named_children)
            elif args_node and hasattr(args_node, 'children'):
                args = [c for c in args_node.children
                        if getattr(c, 'is_named', False)]
        
        # Wrap everything in ASTNode
        return [ASTNode(node=a, parent=call_node, depth=call_node.depth + 1) for a in args]
        
        return []

    def find_url_search_params(self, ast: Any, file_path: str = "") -> List['PotentialParameter']:
        """
        Find hidden GET parameters from URLSearchParams usage.
        
        Detects patterns like:
        - params.get('debug')
        - new URLSearchParams(location.search).get('admin')
        - searchParams.get('token')
        
        Args:
            ast: Parsed AST
            file_path: Path to the file being analyzed
            
        Returns:
            List of PotentialParameter objects
        """
        params: List[PotentialParameter] = []
        
        for node in self.walk(ast):
            if node.type == 'CallExpression':
                callee_name = self.get_callee_name(node)
                
                if callee_name and callee_name.endswith('.get'):
                    args = self.get_call_arguments(node)
                    
                    if args and len(args) > 0:
                        param_name = self._extract_string_value(args[0])
                        
                        if param_name:
                            context = self._get_node_context(node)
                            
                            params.append(PotentialParameter(
                                name=param_name,
                                source='URLSearchParams.get',
                                file_path=file_path,
                                line=self._get_line_number(node),
                                context=context,
                                confidence=0.9
                            ))
        
        return params

    def find_destructured_params(self, ast: Any, file_path: str = "") -> List['PotentialParameter']:
        """
        Find parameters from object destructuring patterns.
        
        Detects patterns like:
        - const { debug, admin } = queryParams
        - const { token } = req.query
        - const { foo, bar } = new URLSearchParams(location.search)
        
        Args:
            ast: Parsed AST
            file_path: Path to the file being analyzed
            
        Returns:
            List of PotentialParameter objects
        """
        params: List[PotentialParameter] = []
        
        for node in self.walk(ast):
            if node.type in ('VariableDeclaration', 'variable_declaration'):
                for declarator in self._get_declarators(node):
                    if self._is_destructuring_pattern(declarator):
                        source_name = self._get_destructuring_source(declarator)
                        
                        if source_name and self._looks_like_query_params(source_name):
                            param_names = self._extract_destructured_names(declarator)
                            
                            for param_name in param_names:
                                context = self._get_node_context(node)
                                
                                params.append(PotentialParameter(
                                    name=param_name,
                                    source=f'destructuring:{source_name}',
                                    file_path=file_path,
                                    line=self._get_line_number(node),
                                    context=context,
                                    confidence=0.7
                                ))
        
        return params

    def find_all_parameters(self, ast: Any, file_path: str = "") -> List['PotentialParameter']:
        """
        Find all potential GET parameters using all detection methods.
        
        Args:
            ast: Parsed AST
            file_path: Path to the file being analyzed
            
        Returns:
            Deduplicated list of PotentialParameter objects
        """
        all_params = []
        
        all_params.extend(self.find_url_search_params(ast, file_path))
        all_params.extend(self.find_destructured_params(ast, file_path))
        
        seen = set()
        unique_params = []
        for param in all_params:
            if param.name not in seen:
                seen.add(param.name)
                unique_params.append(param)
        
        return unique_params

    # ---- Parameter discovery helpers ----------------------------------------

    def _extract_string_value(self, node: Any) -> Optional[str]:
        """Extract string value from a node."""
        if not node:
            return None
        
        # Tree-sitter
        if hasattr(node, 'type'):
            if node.type in ('string', 'string_fragment', 'template_string'):
                if hasattr(node, 'text'):
                    text = node.text.decode('utf-8') if isinstance(node.text, bytes) else str(node.text)
                    return text.strip('"\'`')
        
        # Esprima
        if hasattr(node, 'value'):
            return str(node.value)
        
        return None

    def _get_node_context(self, node: ASTNode, context_lines: int = 1) -> str:
        """Get surrounding code context for a node."""
        if hasattr(node.node, 'text'):
            text = node.node.text
            if isinstance(text, bytes):
                text = text.decode('utf-8')
            return text[:200] if len(text) > 200 else text
        return ""

    def _get_line_number(self, node: ASTNode) -> int:
        """Get line number of a node."""
        if hasattr(node.node, 'start_point'):
            return node.node.start_point[0] + 1
        if hasattr(node.node, 'loc') and hasattr(node.node.loc, 'start'):
            return node.node.loc.start.line
        return 0

    def _get_declarators(self, var_decl_node: ASTNode) -> List[Any]:
        """Get variable declarators from a variable declaration."""
        declarators = []
        
        # Tree-sitter
        if hasattr(var_decl_node.node, 'children'):
            for child in var_decl_node.node.children:
                if hasattr(child, 'type') and 'declarator' in child.type:
                    declarators.append(child)
        
        # Esprima
        if hasattr(var_decl_node.node, 'declarations'):
            declarators = var_decl_node.node.declarations
        
        return declarators

    def _is_destructuring_pattern(self, declarator: Any) -> bool:
        """Check if a declarator uses destructuring."""
        # Tree-sitter
        if hasattr(declarator, 'child_by_field_name'):
            pattern = declarator.child_by_field_name('name')
            if pattern and hasattr(pattern, 'type'):
                return 'object_pattern' in pattern.type or 'array_pattern' in pattern.type
        
        # Esprima
        if hasattr(declarator, 'id') and hasattr(declarator.id, 'type'):
            return declarator.id.type in ('ObjectPattern', 'ArrayPattern')
        
        return False

    def _get_destructuring_source(self, declarator: Any) -> Optional[str]:
        """Get the source object name from a destructuring assignment."""
        # Tree-sitter
        if hasattr(declarator, 'child_by_field_name'):
            value = declarator.child_by_field_name('value')
            if value:
                return self.get_identifier_name(value)
        
        # Esprima
        if hasattr(declarator, 'init'):
            return self.get_identifier_name(declarator.init)
        
        return None

    def _looks_like_query_params(self, name: str) -> bool:
        """Check if a name looks like query parameters."""
        query_indicators = [
            'query', 'params', 'searchparams', 'urlsearchparams',
            'request', 'req', 'search', 'qs'
        ]
        name_lower = name.lower()
        return any(indicator in name_lower for indicator in query_indicators)

    def _extract_destructured_names(self, declarator: Any) -> List[str]:
        """Extract parameter names from destructuring pattern."""
        names = []
        
        # Tree-sitter
        if hasattr(declarator, 'child_by_field_name'):
            pattern = declarator.child_by_field_name('name')
            if pattern and hasattr(pattern, 'children'):
                for child in pattern.children:
                    if hasattr(child, 'type') and 'property' in child.type:
                        key = child.child_by_field_name('key')
                        if key:
                            name = self.get_identifier_name(key)
                            if name:
                                names.append(name)
        
        # Esprima
        if hasattr(declarator, 'id') and hasattr(declarator.id, 'properties'):
            for prop in declarator.id.properties:
                if hasattr(prop, 'key') and hasattr(prop.key, 'name'):
                    names.append(prop.key.name)
        
        return names


# =============================================================================
# Data Classes for Parameter Discovery
# =============================================================================

@dataclass
class PotentialParameter:
    """
    A discovered GET parameter from code analysis.
    
    These are parameters that the application expects to receive,
    discovered through static analysis. Perfect for fuzzing!
    """
    name: str
    source: str  # 'URLSearchParams.get' | 'destructuring:queryParams' | 'other'
    file_path: str
    line: int
    context: str  # surrounding code
    confidence: float = 0.5  # 0.0 to 1.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            'name': self.name,
            'source': self.source,
            'file_path': self.file_path,
            'line': self.line,
            'context': self.context,
            'confidence': self.confidence
        }
