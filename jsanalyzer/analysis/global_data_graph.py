"""
Global Data Graph — Flaw #5
============================

A cross-file symbol table + taint state that persists across all parsed files.

The existing ``InterFileTaintAnalyzer`` builds a per-pair dependency graph
but has no *global* view — e.g. when file C imports from B which imports
from A, the system can't trace a 3-hop taint chain unless all three files
are analyzed together in a single call.

This module provides:
  1. ``GlobalSymbol`` — one entry per exported / re-exported symbol.
  2. ``GlobalDataGraph`` — the shared, incrementally-updated graph.
     • Nodes = (file_path, symbol_name) pairs.
     • Edges = data-flow connections (import, re-export, dynamic, bundler).
  3. Cross-file taint queries:
     • ``is_reachable(src_file, src_var, sink_file, sink_var)``
     • ``all_tainted_exports(file_path)``
  4. Integration with ``RoleInferenceEngine`` — every symbol can carry
     a ``VariableRole`` and ``OwnerType`` from the file where it was defined.

Usage in the pipeline:
  - ``ultimate.py`` instantiates ONE ``GlobalDataGraph`` per scan.
  - As each file is parsed, call ``graph.ingest_file(parsed_file, exports, imports, roles)``.
  - At the end, call ``graph.resolve_cross_file_taint()`` once.
"""

import logging
from enum import Enum
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict, deque

logger = logging.getLogger(__name__)


# =====================================================================
# Data structures
# =====================================================================

class EdgeKind(Enum):
    """How a symbol crosses a file boundary."""
    STATIC_IMPORT = "static_import"       # import { x } from './mod'
    DYNAMIC_IMPORT = "dynamic_import"     # const x = await import('./mod')
    RE_EXPORT = "re_export"               # export { x } from './mod'
    REQUIRE = "require"                   # const x = require('./mod')
    BUNDLER_ALIAS = "bundler_alias"       # webpack alias or barrel export
    GLOBAL_WRITE = "global_write"         # window.X = ... (cross-module)


@dataclass
class GlobalSymbol:
    """One symbol in the global table."""
    name: str
    file_path: str
    line: int
    is_tainted: bool = False
    taint_type: Optional[str] = None        # e.g. "URL", "USER_INPUT"
    role: Optional[str] = None              # From RoleInferenceEngine
    owner: Optional[str] = None             # CLIENT / SERVER / THIRD_PARTY
    is_function: bool = False
    exported: bool = True
    re_exported_from: Optional[str] = None  # Original file if re-exported


@dataclass
class DataEdge:
    """A directed edge from one symbol to another."""
    src_file: str
    src_name: str
    dst_file: str
    dst_name: str
    kind: EdgeKind
    line: int = 0
    confidence: float = 1.0


# =====================================================================
# Global Data Graph
# =====================================================================

class GlobalDataGraph:
    """
    Incrementally-built cross-file data graph.

    Lifecycle:
        graph = GlobalDataGraph()
        for file in all_files:
            graph.ingest_file(file, exports, imports, roles)
        graph.resolve_cross_file_taint()    # propagation pass
        flows = graph.query_taint_flows()   # query
    """

    def __init__(self):
        # Symbol table: (file_path, symbol_name) → GlobalSymbol
        self._symbols: Dict[Tuple[str, str], GlobalSymbol] = {}

        # Adjacency list: (file, name) → list of (file, name)
        self._forward: Dict[Tuple[str, str], List[Tuple[str, str]]] = defaultdict(list)
        self._reverse: Dict[Tuple[str, str], List[Tuple[str, str]]] = defaultdict(list)

        # All edges (for serialization / debug)
        self._edges: List[DataEdge] = []

        # File → list of exported symbol names
        self._exports_by_file: Dict[str, List[str]] = defaultdict(list)

        # Already-ingested files
        self._ingested: Set[str] = set()

        # =====================================================================
        # PATCH #2 — Cross-Function Mutation Tracking  
        # =====================================================================
        
        # Track mutable variables across function boundaries
        # variable_name → {writer_functions: [func_names], reader_functions: [func_names]}
        self._cross_function_mutations: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: {'writers': [], 'readers': []})
        
        # Track function-level variable access patterns
        # function_name → {writes: [var_names], reads: [var_names]}
        self._function_access_patterns: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: {'writes': [], 'reads': []})

        # Call graph: caller → set of callees (for indirect mutation tracking)
        self._call_graph: Dict[str, set] = {}

    # ------------------------------------------------------------------
    # Ingest
    # ------------------------------------------------------------------

    def ingest_file(self, file_path: str,
                    exports: List[Any],
                    imports: List[Any],
                    roles: Optional[Dict[str, Any]] = None):
        """
        Add one file's export/import data to the graph.

        Args:
            file_path: Absolute path to the file.
            exports:   List of ``ModuleExport`` from InterFileTaintAnalyzer.
            imports:   List of ``ModuleImport`` from InterFileTaintAnalyzer.
            roles:     Dict[var_name, InferredRole] from RoleInferenceEngine.
        """
        if file_path in self._ingested:
            return
        self._ingested.add(file_path)

        # Register exports as symbols
        for exp in exports:
            name = exp.name if hasattr(exp, 'name') else str(exp)
            line = getattr(exp, 'line', 0)
            is_tainted = getattr(exp, 'is_tainted', False)
            taint_sources = getattr(exp, 'taint_sources', [])
            is_func = getattr(exp, 'is_function', False)

            sym = GlobalSymbol(
                name=name,
                file_path=file_path,
                line=line,
                is_tainted=is_tainted,
                taint_type=taint_sources[0] if taint_sources else None,
                is_function=is_func,
                exported=True,
            )

            # Annotate with role if available
            if roles and name in roles:
                role_obj = roles[name]
                sym.role = getattr(role_obj, 'role', None)
                if hasattr(sym.role, 'value'):
                    sym.role = sym.role.value
                sym.owner = getattr(role_obj, 'owner', None)
                if hasattr(sym.owner, 'value'):
                    sym.owner = sym.owner.value

            key = (file_path, name)
            self._symbols[key] = sym
            self._exports_by_file[file_path].append(name)

        # Register imports as edges
        for imp in imports:
            local_name = imp.name if hasattr(imp, 'name') else str(imp)
            source_module = getattr(imp, 'source_module', '')
            original_name = getattr(imp, 'original_name', local_name)
            imp_line = getattr(imp, 'line', 0)

            src_key = (source_module, original_name)
            dst_key = (file_path, local_name)

            # Determine edge kind
            kind = EdgeKind.STATIC_IMPORT
            if 'require' in source_module.lower():
                kind = EdgeKind.REQUIRE

            edge = DataEdge(
                src_file=source_module,
                src_name=original_name,
                dst_file=file_path,
                dst_name=local_name,
                kind=kind,
                line=imp_line,
            )
            self._edges.append(edge)
            self._forward[src_key].append(dst_key)
            self._reverse[dst_key].append(src_key)

            # Register import-side symbol if not already there
            if dst_key not in self._symbols:
                self._symbols[dst_key] = GlobalSymbol(
                    name=local_name,
                    file_path=file_path,
                    line=imp_line,
                    exported=False,
                )

    def add_re_export(self, file_path: str, symbol_name: str,
                      original_file: str, original_name: str,
                      line: int = 0):
        """Register a re-export: ``export { x } from './original'``."""
        src_key = (original_file, original_name)
        dst_key = (file_path, symbol_name)
        edge = DataEdge(
            src_file=original_file, src_name=original_name,
            dst_file=file_path, dst_name=symbol_name,
            kind=EdgeKind.RE_EXPORT, line=line,
        )
        self._edges.append(edge)
        self._forward[src_key].append(dst_key)
        self._reverse[dst_key].append(src_key)

        if dst_key not in self._symbols:
            self._symbols[dst_key] = GlobalSymbol(
                name=symbol_name, file_path=file_path,
                line=line, exported=True,
                re_exported_from=original_file,
            )

    def add_dynamic_import(self, file_path: str, local_name: str,
                           source_module: str, line: int = 0):
        """Register a dynamic import: ``const mod = await import('./x')``."""
        src_key = (source_module, 'default')
        dst_key = (file_path, local_name)
        edge = DataEdge(
            src_file=source_module, src_name='default',
            dst_file=file_path, dst_name=local_name,
            kind=EdgeKind.DYNAMIC_IMPORT, line=line,
        )
        self._edges.append(edge)
        self._forward[src_key].append(dst_key)
        self._reverse[dst_key].append(src_key)

    # ------------------------------------------------------------------
    # Taint propagation
    # ------------------------------------------------------------------

    def resolve_cross_file_taint(self, max_hops: int = 5):
        """
        BFS propagation: if a symbol is tainted, every downstream consumer
        gets tainted too (with confidence decay per hop).
        """
        # Seed: all tainted symbols
        queue = deque()
        for key, sym in self._symbols.items():
            if sym.is_tainted:
                queue.append((key, 0, 1.0))  # (key, hop_count, confidence)

        visited: Set[Tuple[str, str]] = set()

        while queue:
            current, hops, confidence = queue.popleft()
            if current in visited or hops > max_hops:
                continue
            visited.add(current)

            # Propagate to all downstream consumers
            for downstream in self._forward.get(current, []):
                if downstream in visited:
                    continue
                ds_sym = self._symbols.get(downstream)
                if ds_sym is None:
                    continue

                # Propagate taint
                new_conf = confidence * 0.85
                if not ds_sym.is_tainted or new_conf > 0.5:
                    ds_sym.is_tainted = True
                    if self._symbols.get(current):
                        ds_sym.taint_type = ds_sym.taint_type or self._symbols[current].taint_type
                    queue.append((downstream, hops + 1, new_conf))

        logger.debug("Cross-file taint propagation complete. "
                      f"{sum(1 for s in self._symbols.values() if s.is_tainted)} "
                      "tainted symbols.")

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def is_reachable(self, src_file: str, src_name: str,
                     dst_file: str, dst_name: str) -> Tuple[bool, List[Tuple[str, str]]]:
        """BFS reachability from (src_file, src_name) → (dst_file, dst_name)."""
        start = (src_file, src_name)
        target = (dst_file, dst_name)

        if start == target:
            return True, [start]

        visited: Set[Tuple[str, str]] = set()
        queue = deque([(start, [start])])

        while queue:
            current, path = queue.popleft()
            if current in visited:
                continue
            visited.add(current)

            for neighbor in self._forward.get(current, []):
                new_path = path + [neighbor]
                if neighbor == target:
                    return True, new_path
                queue.append((neighbor, new_path))

        return False, []

    def all_tainted_exports(self, file_path: str) -> List[GlobalSymbol]:
        """Return all tainted exports for a given file."""
        result = []
        for name in self._exports_by_file.get(file_path, []):
            sym = self._symbols.get((file_path, name))
            if sym and sym.is_tainted:
                result.append(sym)
        return result

    def get_symbol(self, file_path: str, name: str) -> Optional[GlobalSymbol]:
        """Look up a single symbol."""
        return self._symbols.get((file_path, name))

    def query_taint_flows(self) -> List[Dict[str, Any]]:
        """
        Return all cross-file taint flows as serializable dicts.
        Useful for reporting.
        """
        flows = []
        for edge in self._edges:
            src_sym = self._symbols.get((edge.src_file, edge.src_name))
            if src_sym and src_sym.is_tainted:
                dst_sym = self._symbols.get((edge.dst_file, edge.dst_name))
                if dst_sym:
                    flows.append({
                        'source_file': edge.src_file,
                        'source_symbol': edge.src_name,
                        'source_taint': src_sym.taint_type,
                        'dest_file': edge.dst_file,
                        'dest_symbol': edge.dst_name,
                        'dest_tainted': dst_sym.is_tainted,
                        'edge_kind': edge.kind.value,
                        'confidence': edge.confidence,
                    })
        return flows

    @property
    def symbol_count(self) -> int:
        return len(self._symbols)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    @property
    def file_count(self) -> int:
        return len(self._ingested)

    # =====================================================================
    # PATCH #2 — Cross-Function Mutation Analysis Methods (v2)
    # =====================================================================

    def track_function_variable_access(self, function_name: str, 
                                     reads: List[str], 
                                     writes: List[str], 
                                     file_path: str = ""):
        """
        Track which variables a function reads and writes.
        Used to detect cross-function mutation patterns.
        """
        func_key = f"{file_path}#{function_name}" if file_path else function_name
        
        self._function_access_patterns[func_key]['reads'].extend(reads)
        self._function_access_patterns[func_key]['writes'].extend(writes)
        
        for var in reads:
            if func_key not in self._cross_function_mutations[var]['readers']:
                self._cross_function_mutations[var]['readers'].append(func_key)
                
        for var in writes:
            if func_key not in self._cross_function_mutations[var]['writers']:
                self._cross_function_mutations[var]['writers'].append(func_key)

    def track_function_call(self, caller: str, callee: str, file_path: str = ""):
        """Track that caller() invokes callee() — needed for indirect mutation."""
        caller_key = f"{file_path}#{caller}" if file_path else caller
        callee_key = f"{file_path}#{callee}" if file_path else callee
        self._call_graph.setdefault(caller_key, set()).add(callee_key)
    
    def detect_cross_function_mutations(self) -> List[Dict[str, Any]]:
        """
        Detect DIRECT + INDIRECT cross-function mutations.
        
        Direct:   discount() writes `price`, pay() reads `price`
        Indirect: discount() writes `price`, applyDiscount() calls discount(),
                  pay() reads `price`  →  writer=discount, intermediate=applyDiscount
        """
        mutation_risks = []
        
        for var_name, access in self._cross_function_mutations.items():
            writers = access['writers']
            readers = access['readers']
            if not writers or not readers:
                continue
            
            # Direct mutations
            for writer in writers:
                for reader in readers:
                    if writer == reader:
                        continue
                    is_payment = self._is_payment_related_variable(var_name)
                    mutation_risks.append({
                        'type': 'cross_function_mutation',
                        'variable': var_name,
                        'writer': writer.split('#')[-1],
                        'reader': reader.split('#')[-1],
                        'intermediate': None,
                        'functions': [writer.split('#')[-1], reader.split('#')[-1]],
                        'payment_related': is_payment,
                        'risk_level': 'high' if is_payment else 'medium',
                        'line': 0,      # filled by caller if needed
                    })
            
            # Indirect mutations via call graph (transitive closure up to 4 hops)
            for writer in writers:
                # BFS: find all functions that transitively call the writer
                transitive_callers = self._transitive_callers_of(writer, max_hops=4)
                for intermediate_chain in transitive_callers:
                    # intermediate_chain is a list: [direct_caller, ..., root_caller]
                    top_caller = intermediate_chain[-1]
                    for reader in readers:
                        if reader == writer or reader in intermediate_chain:
                            continue
                        is_payment = self._is_payment_related_variable(var_name)
                        chain_names = [writer.split('#')[-1]] + \
                            [c.split('#')[-1] for c in reversed(intermediate_chain)]
                        mutation_risks.append({
                            'type': 'indirect_cross_mutation',
                            'variable': var_name,
                            'writer': writer.split('#')[-1],
                            'intermediate': ' → '.join(
                                c.split('#')[-1] for c in reversed(intermediate_chain)),
                            'reader': reader.split('#')[-1],
                            'functions': chain_names + [reader.split('#')[-1]],
                            'payment_related': is_payment,
                            'risk_level': 'critical' if is_payment else 'high',
                            'line': 0,
                        })
        
        return mutation_risks
    
    def _transitive_callers_of(self, target: str, max_hops: int = 4) -> List[List[str]]:
        """
        BFS to find all call chains that transitively invoke `target`.
        Returns list of chains, each a list from direct-caller → root.
        Example: target=discount, chain=[applyDiscount, finalize]
        meaning finalize() → applyDiscount() → discount().
        """
        results: List[List[str]] = []
        # queue entries: (current_func, chain_so_far)
        queue: List[Tuple[str, List[str]]] = []
        # Seed: direct callers of target
        for caller, callees in self._call_graph.items():
            if target in callees and caller != target:
                queue.append((caller, [caller]))
        visited = {target}
        while queue:
            current, chain = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            results.append(chain)
            if len(chain) >= max_hops:
                continue
            # Expand: who calls current?
            for caller, callees in self._call_graph.items():
                if current in callees and caller not in visited:
                    queue.append((caller, chain + [caller]))
        return results

    def _is_payment_related_variable(self, var_name: str) -> bool:
        """Check if variable name suggests payment-related data.""" 
        payment_indicators = [
            'price', 'total', 'amount', 'cost', 'payment', 'pay', 'charge',
            'discount', 'coupon', 'fee', 'tax', 'balance', 'credit', 'debit',
            'quantity', 'qty', 'subtotal',
        ]
        var_lower = var_name.lower()
        return any(indicator in var_lower for indicator in payment_indicators)

    def compute_transitive_callers(self, func_name: str) -> set:
        """
        Return a flat set of all functions that transitively call *func_name*.

        Convenience wrapper around ``_transitive_callers_of`` — collapses the
        chain lists into a single set of bare function names (file prefixes
        stripped).
        """
        chains = self._transitive_callers_of(func_name)
        result: set = set()
        for chain in chains:
            for caller in chain:
                result.add(caller.split('#')[-1])
        return result
    
    def get_cross_function_mutation_facts(self) -> List[Dict[str, Any]]:
        """Return cross-function mutations as structured facts for reasoning engine."""
        mutations = self.detect_cross_function_mutations()
        facts = []
        for mutation in mutations:
            if mutation['payment_related']:
                facts.append({
                    'fact_type': 'cross_function_payment_mutation',
                    'variable': mutation['variable'],
                    'risk_multiplier': 3.0 if mutation['type'] == 'indirect_cross_mutation' else 2.0,
                    'evidence': (
                        f"Variable '{mutation['variable']}' written by {mutation['writer']}"
                        + (f" via {mutation['intermediate']}" if mutation['intermediate'] else "")
                        + f", read by {mutation['reader']}"
                    ),
                    'metadata': mutation,
                })
        return facts

    # =====================================================================
    # PHASE 5 — Cross-File Taint Integration
    # =====================================================================

    def ingest_taint_results(self, file_path: str,
                             tainted_vars: List[str],
                             taint_flows: List[Any] = None) -> None:
        """
        After TaintEngine analyzes a file, feed its taint results back
        into the GlobalDataGraph so taint propagates across files.
        
        If file A exports a tainted variable, every file importing it
        should know that variable carries taint.
        
        Args:
            file_path: Absolute path to the analyzed file.
            tainted_vars: List of variable names marked as tainted.
            taint_flows: Optional list of TaintFlow objects from the engine.
        """
        for var_name in tainted_vars:
            key = (file_path, var_name)
            sym = self._symbols.get(key)
            if sym:
                sym.is_tainted = True
                if not sym.taint_type:
                    sym.taint_type = "USER_INPUT"
            else:
                # Register as a tainted non-exported symbol
                # (still useful if re-exported or accessed via namespace)
                self._symbols[key] = GlobalSymbol(
                    name=var_name,
                    file_path=file_path,
                    line=0,
                    is_tainted=True,
                    taint_type="USER_INPUT",
                    exported=False,
                )

        # If we have flow data, check if any sinks involve exported symbols
        if taint_flows:
            for flow in taint_flows:
                source_name = getattr(flow, 'source_name', '') or \
                              getattr(getattr(flow, 'source', None), 'name', '')
                if source_name:
                    key = (file_path, source_name)
                    if key in self._symbols:
                        self._symbols[key].is_tainted = True

    def get_imported_taint_for_file(
        self, file_path: str
    ) -> List[Dict[str, Any]]:
        """
        Get all tainted symbols imported into a specific file.
        
        Used by TaintEngine to inject cross-file taint sources
        before per-file analysis begins.
        
        Returns list of dicts:
            [{
                'variable': 'getUser',
                'source_file': '/app/services/user.js',
                'taint_type': 'USER_INPUT',
                'confidence': 0.85
            }, ...]
        """
        results = []
        
        for edge in self._edges:
            if edge.dst_file != file_path:
                continue
            
            # Check if the source symbol is tainted
            src_key = (edge.src_file, edge.src_name)
            src_sym = self._symbols.get(src_key)
            
            if src_sym and src_sym.is_tainted:
                results.append({
                    'variable': edge.dst_name,
                    'source_file': edge.src_file,
                    'source_name': edge.src_name,
                    'taint_type': src_sym.taint_type or 'USER_INPUT',
                    'confidence': edge.confidence,
                    'edge_kind': edge.kind.value,
                })
        
        return results

    def get_cross_file_findings(self) -> List[Dict[str, Any]]:
        """
        After all files are analyzed, generate cross-file vulnerability findings.
        
        These are taint flows that span 2+ files, e.g.:
        routes.js → service.js → db.js (SQL injection)
        
        Returns list of structured finding dicts ready for reporting.
        """
        findings = []
        
        # Find all tainted symbols that flow to other files
        for edge in self._edges:
            src_key = (edge.src_file, edge.src_name)
            dst_key = (edge.dst_file, edge.dst_name)
            
            src_sym = self._symbols.get(src_key)
            dst_sym = self._symbols.get(dst_key)
            
            if not src_sym or not src_sym.is_tainted:
                continue
            if not dst_sym:
                continue
            
            # Check if the destination has downstream sinks
            # by checking if taint propagated further
            downstream_tainted = []
            for fwd_key in self._forward.get(dst_key, []):
                fwd_sym = self._symbols.get(fwd_key)
                if fwd_sym and fwd_sym.is_tainted:
                    downstream_tainted.append(fwd_key)
            
            # Calculate confidence based on hop distance
            reachable, path = self.is_reachable(
                edge.src_file, edge.src_name,
                edge.dst_file, edge.dst_name
            )
            
            hop_count = len(path) - 1 if path else 1
            confidence = max(0.5, 1.0 - (hop_count * 0.15))
            
            findings.append({
                'type': 'cross_file_taint_flow',
                'source_file': edge.src_file,
                'source_symbol': edge.src_name,
                'source_taint_type': src_sym.taint_type,
                'dest_file': edge.dst_file,
                'dest_symbol': edge.dst_name,
                'hop_count': hop_count,
                'confidence': round(confidence, 2),
                'path': [(f, n) for f, n in path] if path else [],
                'downstream_count': len(downstream_tainted),
                'edge_kind': edge.kind.value,
            })
        
        logger.info(f"Phase 5: Generated {len(findings)} cross-file findings")
        return findings
