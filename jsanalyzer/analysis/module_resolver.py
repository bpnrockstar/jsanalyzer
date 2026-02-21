"""
Module Resolver — Phase 5, Component 1
========================================

Resolves JavaScript module specifiers to actual file paths on disk.

This is the missing link that allows cross-file taint analysis:
  - ``import { getUser } from './services/user'`` → resolves to absolute path
  - ``const utils = require('../shared/utils')``  → resolves to absolute path
  - ``import cfg from '@app/config'``             → resolves via alias

Resolution algorithm (mirrors Node.js):
  1. Exact path match
  2. Try extensions: .js, .ts, .jsx, .tsx, .mjs, .cjs
  3. Try directory index: ./dir → ./dir/index.js
  4. Check package.json "main" field
  5. Check tsconfig/jsconfig "paths" aliases
  6. Skip Node builtins (fs, path, crypto, etc.)

Usage::

    resolver = ModuleResolver(project_root="/app")
    resolver.set_file_index(all_file_paths)
    
    abs_path = resolver.resolve("./utils", from_file="/app/src/routes.js")
    # → "/app/src/utils.js"
    
    dep_graph = resolver.build_dependency_graph(parsed_files)
    # → {"routes.js": ["utils.js", "service.js"], ...}
"""

import logging
import os
import json
from typing import Dict, List, Set, Optional, Tuple, Any
from pathlib import Path, PurePosixPath
from dataclasses import dataclass, field
from collections import defaultdict

logger = logging.getLogger(__name__)


# =====================================================================
# Constants
# =====================================================================

# Node.js built-in modules — never resolve these to files
NODE_BUILTINS = frozenset({
    'assert', 'buffer', 'child_process', 'cluster', 'console', 'constants',
    'crypto', 'dgram', 'dns', 'domain', 'events', 'fs', 'http', 'http2',
    'https', 'inspector', 'module', 'net', 'os', 'path', 'perf_hooks',
    'process', 'punycode', 'querystring', 'readline', 'repl', 'stream',
    'string_decoder', 'sys', 'timers', 'tls', 'tty', 'url', 'util',
    'v8', 'vm', 'worker_threads', 'zlib',
    # Prefixed variants (node:fs, node:path, etc.)
    'node:fs', 'node:path', 'node:crypto', 'node:http', 'node:https',
    'node:url', 'node:util', 'node:stream', 'node:events', 'node:os',
    'node:child_process', 'node:worker_threads', 'node:buffer',
    'node:querystring', 'node:net', 'node:tls', 'node:dns',
    'node:assert', 'node:zlib', 'node:readline', 'node:cluster',
})

# Extensions to try (in order of priority)
JS_EXTENSIONS = ('.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs')

# Index file names to try for directory imports
INDEX_FILES = ('index.js', 'index.ts', 'index.jsx', 'index.tsx', 'index.mjs')

# Third-party module prefixes to skip
THIRD_PARTY_PREFIXES = frozenset({
    'react', 'vue', 'angular', 'next', 'express', 'lodash', 'axios',
    'moment', 'jquery', 'bootstrap', 'webpack', 'babel', 'eslint',
    'typescript', 'prettier', 'jest', 'mocha', 'chai', 'sinon',
    '@types/', '@babel/', '@testing-library/', '@angular/', '@vue/',
})


# =====================================================================
# Data structures
# =====================================================================

@dataclass
class ResolvedImport:
    """One resolved import relationship."""
    specifier: str          # Original import string (e.g., './utils')
    from_file: str          # File containing the import
    resolved_path: str      # Absolute resolved path (or '' if unresolved)
    imported_names: List[str] = field(default_factory=list)  # { foo, bar }
    is_default: bool = False
    is_namespace: bool = False  # import * as ns
    is_dynamic: bool = False    # import('./lazy')
    is_builtin: bool = False    # fs, path, etc.
    is_third_party: bool = False  # node_modules
    line: int = 0


@dataclass 
class ModuleDependency:
    """Directed edge in the module dependency graph."""
    source_file: str        # File that imports
    target_file: str        # File being imported
    imported_symbols: List[str] = field(default_factory=list)
    edge_type: str = "static"  # static, dynamic, require, re_export
    line: int = 0


# =====================================================================
# Module Resolver
# =====================================================================

class ModuleResolver:
    """
    Resolves JavaScript/TypeScript module specifiers to file paths.
    
    Mimics the Node.js module resolution algorithm with extensions
    for TypeScript paths, webpack aliases, and barrel exports.
    
    Bug bounty relevance:
    - Connects taint flows across file boundaries
    - Resolves shared utility imports to find unsafe shared code
    - Detects re-export chains that may hide vulnerability origins
    """

    def __init__(self, project_root: str = ""):
        self._project_root = os.path.abspath(project_root) if project_root else ""
        
        # Fast lookup: basename → list of absolute paths
        self._file_index: Dict[str, List[str]] = defaultdict(list)
        
        # All known file paths (normalized)
        self._all_files: Set[str] = set()
        
        # Alias map: @alias/path → actual/path (from tsconfig/jsconfig)
        self._aliases: Dict[str, str] = {}
        
        # Resolution cache: (specifier, from_file) → resolved_path
        self._cache: Dict[Tuple[str, str], Optional[str]] = {}
        
        # Stats
        self._resolve_count = 0
        self._cache_hits = 0
        self._miss_count = 0
        
        # Auto-detect project aliases
        if self._project_root:
            self._load_aliases()

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------

    def set_file_index(self, file_paths: List[str]) -> None:
        """
        Build file index from all known file paths in the project.
        Must be called before resolve() to enable fast lookups.
        """
        self._all_files.clear()
        self._file_index.clear()
        
        for fp in file_paths:
            norm = self._normalize_path(fp)
            self._all_files.add(norm)
            
            # Index by basename (for fuzzy matching)
            basename = os.path.basename(norm)
            self._file_index[basename].append(norm)
            
            # Also index without extension
            name_no_ext = os.path.splitext(basename)[0]
            self._file_index[name_no_ext].append(norm)
        
        logger.debug(f"ModuleResolver indexed {len(self._all_files)} files")

    def _load_aliases(self) -> None:
        """Load path aliases from tsconfig.json / jsconfig.json."""
        for config_name in ('tsconfig.json', 'jsconfig.json'):
            config_path = os.path.join(self._project_root, config_name)
            if os.path.isfile(config_path):
                try:
                    with open(config_path, 'r', encoding='utf-8') as f:
                        config = json.load(f)
                    
                    paths = config.get('compilerOptions', {}).get('paths', {})
                    base_url = config.get('compilerOptions', {}).get('baseUrl', '.')
                    base_dir = os.path.join(self._project_root, base_url)
                    
                    for alias, targets in paths.items():
                        # "@app/*" → ["src/*"]
                        alias_prefix = alias.rstrip('*').rstrip('/')
                        if targets and isinstance(targets, list):
                            target_prefix = targets[0].rstrip('*').rstrip('/')
                            self._aliases[alias_prefix] = os.path.join(base_dir, target_prefix)
                    
                    if self._aliases:
                        logger.debug(f"Loaded {len(self._aliases)} path aliases from {config_name}")
                    break  # Use first config found
                    
                except (json.JSONDecodeError, KeyError, OSError) as e:
                    logger.debug(f"Failed to parse {config_name}: {e}")

    # ------------------------------------------------------------------
    # Core Resolution
    # ------------------------------------------------------------------

    def resolve(self, specifier: str, from_file: str) -> Optional[str]:
        """
        Resolve a module specifier to an absolute file path.
        
        Args:
            specifier: Import specifier (e.g., './utils', 'express', '@app/config')
            from_file: Absolute path of the file containing the import
            
        Returns:
            Absolute file path, or None if unresolvable (builtin/third-party/missing)
        """
        self._resolve_count += 1
        
        # Cache check
        cache_key = (specifier, from_file)
        if cache_key in self._cache:
            self._cache_hits += 1
            return self._cache[cache_key]
        
        result = self._resolve_uncached(specifier, from_file)
        self._cache[cache_key] = result
        
        if result is None:
            self._miss_count += 1
            
        return result

    def _resolve_uncached(self, specifier: str, from_file: str) -> Optional[str]:
        """Internal resolution without caching."""
        
        # 1. Skip Node.js builtins
        base_specifier = specifier.split('/')[0] if '/' in specifier else specifier
        if base_specifier in NODE_BUILTINS or specifier in NODE_BUILTINS:
            return None
        
        # 2. Skip obvious third-party modules (no ./ or ../ prefix)
        if not specifier.startswith('.') and not specifier.startswith('/'):
            # Check if it's an alias first
            alias_resolved = self._resolve_alias(specifier)
            if alias_resolved:
                return self._try_resolve_path(alias_resolved)
            
            # Skip third-party
            if self._is_third_party(specifier):
                return None
            
            # Try as project-root-relative (some bundlers support this)
            if self._project_root:
                root_relative = os.path.join(self._project_root, specifier)
                resolved = self._try_resolve_path(root_relative)
                if resolved:
                    return resolved
            
            return None
        
        # 3. Relative import — resolve from importing file's directory
        from_dir = os.path.dirname(os.path.abspath(from_file))
        target = os.path.normpath(os.path.join(from_dir, specifier))
        
        return self._try_resolve_path(target)

    def _try_resolve_path(self, target: str) -> Optional[str]:
        """
        Try to resolve a path, checking:
        1. Exact match
        2. With JS/TS extensions
        3. As directory with index file
        4. Package.json main field
        """
        target = self._normalize_path(target)
        
        # 1. Exact match
        if target in self._all_files:
            return target
        
        # Also check filesystem directly (if file index isn't complete)
        if os.path.isfile(target):
            return self._normalize_path(target)
        
        # 2. Try adding extensions
        for ext in JS_EXTENSIONS:
            candidate = target + ext
            if candidate in self._all_files or os.path.isfile(candidate):
                return self._normalize_path(candidate)
        
        # 3. Directory with index file
        if os.path.isdir(target):
            for idx in INDEX_FILES:
                candidate = os.path.join(target, idx)
                if candidate in self._all_files or os.path.isfile(candidate):
                    return self._normalize_path(candidate)
        
        # Also try target/index without checking isdir (file index may not have dirs)
        for idx in INDEX_FILES:
            candidate = os.path.join(target, idx)
            if candidate in self._all_files:
                return self._normalize_path(candidate)
        
        # 4. Package.json main field (for directory imports)
        pkg_json = os.path.join(target, 'package.json')
        if os.path.isfile(pkg_json):
            try:
                with open(pkg_json, 'r', encoding='utf-8') as f:
                    pkg = json.load(f)
                main_field = pkg.get('main', '') or pkg.get('module', '')
                if main_field:
                    main_path = os.path.join(target, main_field)
                    resolved = self._try_resolve_path(main_path)
                    if resolved:
                        return resolved
            except (json.JSONDecodeError, OSError):
                pass
        
        return None

    def _resolve_alias(self, specifier: str) -> Optional[str]:
        """Resolve a path alias like @app/utils → /project/src/utils."""
        for alias_prefix, real_prefix in self._aliases.items():
            if specifier == alias_prefix or specifier.startswith(alias_prefix + '/'):
                remainder = specifier[len(alias_prefix):].lstrip('/')
                return os.path.join(real_prefix, remainder) if remainder else real_prefix
        return None

    def _is_third_party(self, specifier: str) -> bool:
        """Check if specifier is a third-party NPM package."""
        base = specifier.split('/')[0]
        
        # Scoped packages: @scope/package
        if base.startswith('@') and '/' in specifier:
            scoped = '/'.join(specifier.split('/')[:2])
            if scoped in THIRD_PARTY_PREFIXES:
                return True
            # Any @scope/ package that's not in our aliases is third-party
            if scoped not in self._aliases and base not in self._aliases:
                return True
        
        # Known third-party
        if base in THIRD_PARTY_PREFIXES:
            return True
        
        # Heuristic: bare specifiers without ./ are usually npm packages
        # Exception: our known aliases
        if not specifier.startswith('.') and not specifier.startswith('/'):
            if base not in self._aliases:
                return True
        
        return False

    # ------------------------------------------------------------------
    # Dependency Graph Builder
    # ------------------------------------------------------------------

    def build_dependency_graph(
        self, 
        file_contents: Dict[str, str]
    ) -> Tuple[List[ModuleDependency], Dict[str, List[str]]]:
        """
        Build a complete module dependency graph from all files.
        
        Args:
            file_contents: Dict of {file_path: source_code}
            
        Returns:
            Tuple of (list of ModuleDependency edges, adjacency dict)
        """
        dependencies: List[ModuleDependency] = []
        adjacency: Dict[str, List[str]] = defaultdict(list)
        
        for file_path, content in file_contents.items():
            imports = self.extract_imports(content, file_path)
            
            for imp in imports:
                if imp.resolved_path and not imp.is_builtin and not imp.is_third_party:
                    dep = ModuleDependency(
                        source_file=file_path,
                        target_file=imp.resolved_path,
                        imported_symbols=imp.imported_names,
                        edge_type="dynamic" if imp.is_dynamic else "static",
                        line=imp.line,
                    )
                    dependencies.append(dep)
                    if imp.resolved_path not in adjacency[file_path]:
                        adjacency[file_path].append(imp.resolved_path)
        
        logger.info(f"Module dependency graph: {len(file_contents)} files, "
                     f"{len(dependencies)} edges")
        return dependencies, dict(adjacency)

    # ------------------------------------------------------------------
    # Import Extraction (lightweight AST-free for speed)
    # ------------------------------------------------------------------

    def extract_imports(self, content: str, file_path: str) -> List[ResolvedImport]:
        """
        Extract and resolve all imports from file content.
        Uses regex for speed (AST parsing is done separately by TaintEngine).
        """
        import re
        imports: List[ResolvedImport] = []
        
        lines = content.split('\n')
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            
            # Skip comments
            if stripped.startswith('//') or stripped.startswith('*'):
                continue
            
            # ES Module: import { foo, bar } from 'module'
            # import default from 'module'
            # import * as ns from 'module'
            esm_match = re.search(
                r'''import\s+(?:({[^}]+})|(\*\s+as\s+\w+)|(\w+))\s+from\s+['"]([^'"]+)['"]''',
                stripped
            )
            if esm_match:
                named = esm_match.group(1)
                namespace = esm_match.group(2)
                default = esm_match.group(3)
                specifier = esm_match.group(4)
                
                names = []
                is_default = False
                is_ns = False
                
                if named:
                    # { foo, bar as baz }
                    names = [n.strip().split(' as ')[0].strip() 
                            for n in named.strip('{}').split(',')
                            if n.strip()]
                elif namespace:
                    is_ns = True
                elif default:
                    is_default = True
                    names = [default]
                
                resolved = self.resolve(specifier, file_path)
                imports.append(ResolvedImport(
                    specifier=specifier,
                    from_file=file_path,
                    resolved_path=resolved or '',
                    imported_names=names,
                    is_default=is_default,
                    is_namespace=is_ns,
                    is_builtin=specifier.split('/')[0] in NODE_BUILTINS,
                    is_third_party=self._is_third_party(specifier),
                    line=line_num,
                ))
                continue
            
            # Side-effect import: import 'module'
            side_effect = re.search(r'''import\s+['"]([^'"]+)['"]''', stripped)
            if side_effect and 'from' not in stripped:
                specifier = side_effect.group(1)
                resolved = self.resolve(specifier, file_path)
                imports.append(ResolvedImport(
                    specifier=specifier,
                    from_file=file_path,
                    resolved_path=resolved or '',
                    is_builtin=specifier.split('/')[0] in NODE_BUILTINS,
                    is_third_party=self._is_third_party(specifier),
                    line=line_num,
                ))
                continue
            
            # CommonJS: const foo = require('module')
            # const { foo, bar } = require('module')
            cjs_match = re.search(
                r'''(?:const|let|var)\s+(?:({[^}]+})|(\w+))\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)''',
                stripped
            )
            if cjs_match:
                destructured = cjs_match.group(1)
                single = cjs_match.group(2)
                specifier = cjs_match.group(3)
                
                names = []
                if destructured:
                    names = [n.strip().split(':')[0].strip()
                            for n in destructured.strip('{}').split(',')
                            if n.strip()]
                elif single:
                    names = [single]
                
                resolved = self.resolve(specifier, file_path)
                imports.append(ResolvedImport(
                    specifier=specifier,
                    from_file=file_path,
                    resolved_path=resolved or '',
                    imported_names=names,
                    is_builtin=specifier.split('/')[0] in NODE_BUILTINS,
                    is_third_party=self._is_third_party(specifier),
                    line=line_num,
                ))
                continue
            
            # Dynamic import: import('./lazy')
            dyn_match = re.search(r'''import\s*\(\s*['"]([^'"]+)['"]\s*\)''', stripped)
            if dyn_match:
                specifier = dyn_match.group(1)
                resolved = self.resolve(specifier, file_path)
                imports.append(ResolvedImport(
                    specifier=specifier,
                    from_file=file_path,
                    resolved_path=resolved or '',
                    is_dynamic=True,
                    is_builtin=specifier.split('/')[0] in NODE_BUILTINS,
                    is_third_party=self._is_third_party(specifier),
                    line=line_num,
                ))
                continue
            
            # Re-exports: export { foo } from 'module'
            reexport = re.search(
                r'''export\s+(?:({[^}]+})|\*)\s+from\s+['"]([^'"]+)['"]''',
                stripped
            )
            if reexport:
                named = reexport.group(1)
                specifier = reexport.group(2)
                names = []
                if named:
                    names = [n.strip().split(' as ')[0].strip()
                            for n in named.strip('{}').split(',')
                            if n.strip()]
                
                resolved = self.resolve(specifier, file_path)
                imports.append(ResolvedImport(
                    specifier=specifier,
                    from_file=file_path,
                    resolved_path=resolved or '',
                    imported_names=names,
                    is_builtin=specifier.split('/')[0] in NODE_BUILTINS,
                    is_third_party=self._is_third_party(specifier),
                    line=line_num,
                ))
        
        return imports

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    def _normalize_path(self, path: str) -> str:
        """Normalize a file path for consistent comparisons."""
        return os.path.normpath(os.path.abspath(path)).replace('\\', '/')

    def get_stats(self) -> Dict[str, int]:
        """Get resolution statistics."""
        return {
            'total_resolves': self._resolve_count,
            'cache_hits': self._cache_hits,
            'cache_misses': self._miss_count,
            'indexed_files': len(self._all_files),
            'aliases': len(self._aliases),
        }

    def get_import_map(self, file_path: str, content: str) -> Dict[str, str]:
        """
        Get a map of local import names → resolved file paths.
        
        Used by TaintEngine to know which variables came from which files.
        
        Returns:
            Dict[local_name, resolved_file_path]
        """
        result: Dict[str, str] = {}
        imports = self.extract_imports(content, file_path)
        
        for imp in imports:
            if imp.resolved_path and not imp.is_builtin and not imp.is_third_party:
                for name in imp.imported_names:
                    result[name] = imp.resolved_path
        
        return result

    def detect_circular_imports(
        self, adjacency: Dict[str, List[str]]
    ) -> List[List[str]]:
        """
        Detect circular import chains (A→B→C→A).
        
        Circular imports can cause subtle bugs and are interesting
        from a security perspective (initialization order issues).
        """
        cycles: List[List[str]] = []
        visited: Set[str] = set()
        rec_stack: Set[str] = set()
        
        def dfs(node: str, path: List[str]):
            visited.add(node)
            rec_stack.add(node)
            
            for neighbor in adjacency.get(node, []):
                if neighbor not in visited:
                    dfs(neighbor, path + [neighbor])
                elif neighbor in rec_stack:
                    # Found cycle
                    cycle_start = path.index(neighbor) if neighbor in path else 0
                    cycle = path[cycle_start:] + [neighbor]
                    if len(cycle) > 1:
                        cycles.append(cycle)
            
            rec_stack.discard(node)
        
        for node in adjacency:
            if node not in visited:
                dfs(node, [node])
        
        return cycles
