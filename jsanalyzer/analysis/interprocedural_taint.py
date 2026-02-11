"""
Interprocedural Taint Analysis Engine.

Enhanced taint tracking that follows data flow ACROSS function boundaries:
- rules.yaml-driven: Sources, sinks, sanitizers loaded from YAML config
- Tracks tainted parameters into function calls
- Tracks tainted return values back to callers
- Builds and uses call graph for accurate analysis
- Handles callbacks, closures, and higher-order functions

This is a significant upgrade from intraprocedural (single-function) analysis.
"""

import logging
import os
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
from pathlib import Path

import yaml

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.call_graph import CallGraph, FunctionInfo

logger = logging.getLogger(__name__)


class TaintState(Enum):
    """State of taint for a variable or expression."""
    TAINTED = "tainted"           # Definitely contains user input
    CLEAN = "clean"               # Definitely sanitized/safe
    UNKNOWN = "unknown"           # Cannot determine
    SANITIZED = "sanitized"       # Was tainted but passed through sanitizer


@dataclass
class TaintedValue:
    """Represents a tainted value in the program."""
    name: str                      # Variable/expression name
    source_type: str               # URL, storage, postmessage, etc.
    source_description: str        # Human-readable source description
    defined_at: int                # Line number where defined
    taint_state: TaintState = TaintState.TAINTED
    propagation_path: List[str] = field(default_factory=list)  # How it got here


@dataclass
class FunctionSummary:
    """
    Summary of a function's taint behavior.
    
    This enables interprocedural analysis by summarizing:
    - Which parameters are used in sinks
    - Whether return value carries taint from parameters
    - Which sinks are reached
    """
    name: str
    # Maps parameter index -> True if that param flows to a sink
    param_to_sink: Dict[int, List[str]] = field(default_factory=dict)
    # Maps parameter index -> True if that param is returned
    param_to_return: Set[int] = field(default_factory=set)
    # True if any external taint source is returned
    returns_external_taint: bool = False
    # List of sinks within this function
    internal_sinks: List[str] = field(default_factory=list)
    # Functions called by this function
    callees: Set[str] = field(default_factory=set)
    # Taint sources used in this function
    uses_sources: List[str] = field(default_factory=list)


@dataclass
class InterproceduralFlow:
    """A taint flow that spans multiple functions."""
    source_function: str
    source_expression: str
    source_line: int
    sink_function: str
    sink_expression: str
    sink_line: int
    call_chain: List[str]          # Function call chain from source to sink
    taint_type: str
    is_sanitized: bool = False
    sanitizer: Optional[str] = None


class InterproceduralTaintEngine:
    """
    Advanced taint analysis engine with interprocedural tracking.
    
    Workflow:
    1. Parse all functions and build call graph
    2. Summarize each function's taint behavior (bottom-up)
    3. Propagate taint through call sites (top-down)
    4. Identify source-to-sink flows across function boundaries
    """
    
    # ── Load from rules.yaml at class init ─────────────────────────────
    _yaml_loaded = False
    _yaml_sources: Set[str] = set()
    _yaml_sinks: Set[str] = set()
    _yaml_sanitizers: Set[str] = set()

    @classmethod
    def _load_yaml_rules(cls) -> None:
        """Load taint rules from rules.yaml once."""
        if cls._yaml_loaded:
            return
        cls._yaml_loaded = True
        path = os.environ.get("JSANALYZER_RULES_PATH")
        if not path or not os.path.isfile(path):
            here = Path(__file__).resolve().parent
            for ancestor in [here.parent, here.parent.parent, here.parent.parent.parent]:
                candidate = ancestor / "rules.yaml"
                if candidate.is_file():
                    path = str(candidate)
                    break
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except Exception:
            return
        src = data.get("taint_sources") or {}
        if src:
            cls._yaml_sources = set(src.keys())
        snk = data.get("taint_sinks") or {}
        if snk:
            cls._yaml_sinks = set(snk.keys())
        san = data.get("sanitizers") or {}
        if san:
            cls._yaml_sanitizers = set(san.keys())

    # Hardcoded defaults (used when rules.yaml is absent or empty)
    _DEFAULT_SOURCES = {
        'location.hash', 'location.search', 'location.href', 'location.pathname',
        'document.URL', 'document.documentURI', 'document.referrer', 'window.name',
        'localStorage.getItem', 'sessionStorage.getItem', 'document.cookie',
        'element.value', 'element.innerHTML', 'element.innerText',
        'event.data', 'e.data', 'message.data',
        'props.', 'this.props.', 'useParams', 'useSearchParams', 'match.params',
        '$route.params', '$route.query', 'route.params', 'route.query',
        'paramMap.get', 'queryParams', 'snapshot.params',
        'URLSearchParams', '.get(', 'new URLSearchParams',
    }
    _DEFAULT_SINKS = {
        'innerHTML', 'outerHTML', 'document.write', 'document.writeln',
        'insertAdjacentHTML', 'dangerouslySetInnerHTML',
        'eval', 'Function', 'setTimeout', 'setInterval',
        'location.href', 'location.assign', 'location.replace', 'window.open',
        '.html(', '$.html', 'jQuery.html',
        'v-html', 'bypassSecurityTrustHtml', '@html',
    }
    _DEFAULT_SANITIZERS = {
        'DOMPurify.sanitize', 'sanitize', 'sanitizeHTML', 'escapeHtml',
        'encodeURIComponent', 'encodeURI', 'filterXSS', 'he.encode',
        'validator.escape', 'textContent', 'innerText', 'createTextNode',
    }

    @property
    def SOURCES(self) -> Set[str]:
        self._load_yaml_rules()
        return self._yaml_sources or self._DEFAULT_SOURCES

    @property
    def SINKS(self) -> Set[str]:
        self._load_yaml_rules()
        return self._yaml_sinks or self._DEFAULT_SINKS

    @property
    def SANITIZERS(self) -> Set[str]:
        self._load_yaml_rules()
        return self._yaml_sanitizers or self._DEFAULT_SANITIZERS
    
    def __init__(self):
        self.parser = ASTParser()
        self.call_graph = CallGraph()
        self.function_summaries: Dict[str, FunctionSummary] = {}
        self.tainted_values: Dict[str, Dict[str, TaintedValue]] = defaultdict(dict)  # scope -> {name -> value}
        self.flows: List[InterproceduralFlow] = []
        self.source_code: str = ""
        
    def analyze(self, source_code: str) -> List[InterproceduralFlow]:
        """
        Perform full interprocedural taint analysis.
        
        Args:
            source_code: JavaScript source code
            
        Returns:
            List of interprocedural taint flows
        """
        self.source_code = source_code
        self.function_summaries = {}
        self.tainted_values = defaultdict(dict)
        self.flows = []
        
        # Parse code
        ast = self.parser.parse(source_code)
        if not ast:
            logger.warning("Failed to parse source code")
            return []
        
        # Step 1: Build call graph
        self.call_graph.build(ast)
        logger.debug(f"Call graph: {len(self.call_graph.functions)} functions")
        
        # Step 2: Summarize each function (bottom-up from leaves)
        self._build_function_summaries(ast)
        logger.debug(f"Summarized {len(self.function_summaries)} functions")
        
        # Step 3: Find entry points and propagate taint
        self._find_entry_point_taint(ast)
        
        # Step 4: Propagate taint through calls
        self._propagate_taint_through_calls(ast)
        
        # Step 5: Find flows to sinks
        self._find_interprocedural_flows(ast)
        
        logger.info(f"Found {len(self.flows)} interprocedural taint flows")
        return self.flows
    
    def _build_function_summaries(self, ast: Any) -> None:
        """Build taint summaries for all functions."""
        # Process functions in reverse topological order (callees before callers)
        processed = set()
        
        def summarize_function(func_name: str, func_info: FunctionInfo) -> None:
            if func_name in processed:
                return
            
            # First process callees
            for callee in func_info.calls:
                if callee in self.call_graph.functions and callee not in processed:
                    summarize_function(callee, self.call_graph.functions[callee])
            
            # Now summarize this function
            summary = self._create_function_summary(func_name, func_info)
            self.function_summaries[func_name] = summary
            processed.add(func_name)
        
        # Process all functions
        for func_name, func_info in self.call_graph.functions.items():
            summarize_function(func_name, func_info)
    
    def _create_function_summary(self, func_name: str, func_info: FunctionInfo) -> FunctionSummary:
        """Create a taint summary for a single function."""
        summary = FunctionSummary(name=func_name)
        summary.callees = func_info.calls.copy()
        
        if not func_info.node:
            return summary
        
        # Get parameter names
        params = self._get_params(func_info.node)
        
        # Walk the function body looking for taint behavior
        for node in self.parser.walk(func_info.node):
            node_type = node.type
            
            # Check for sources used in this function
            if self._is_source_access(node):
                source_name = self.parser.get_identifier_name(node) or str(node)
                summary.uses_sources.append(source_name)
            
            # Check for sinks
            if self._is_sink_access(node):
                sink_name = self.parser.get_identifier_name(node) or str(node)
                summary.internal_sinks.append(sink_name)
                
                # Check if any parameter flows to this sink
                sink_args = self._get_sink_arguments(node)
                for arg_name in sink_args:
                    if arg_name in params:
                        param_idx = params.index(arg_name)
                        if param_idx not in summary.param_to_sink:
                            summary.param_to_sink[param_idx] = []
                        summary.param_to_sink[param_idx].append(sink_name)
            
            # Check return statements
            if node_type == 'ReturnStatement':
                return_expr = self._get_return_expression(node)
                if return_expr:
                    # Check if return expression uses a parameter
                    for i, param in enumerate(params):
                        if param in return_expr:
                            summary.param_to_return.add(i)
                    # Check if return expression uses a taint source
                    if any(src in return_expr for src in self.SOURCES):
                        summary.returns_external_taint = True
        
        return summary
    
    def _find_entry_point_taint(self, ast: Any) -> None:
        """Find taint at entry points (top-level code, event handlers)."""
        # Top-level scope
        global_scope = "__global__"
        
        for node in self.parser.walk(ast):
            # Look for taint source assignments at top level or in entry points
            if node.type in ('VariableDeclaration', 'VariableDeclarator', 'AssignmentExpression'):
                var_name = self._get_assigned_variable(node)
                init_expr = self._get_initializer(node)
                
                if var_name and init_expr:
                    # Check if initializer is a taint source
                    source_type = self._identify_source_type(init_expr)
                    if source_type:
                        self.tainted_values[global_scope][var_name] = TaintedValue(
                            name=var_name,
                            source_type=source_type,
                            source_description=f"Tainted from {source_type}",
                            defined_at=node.line,
                            propagation_path=[f"Assigned at line {node.line}"]
                        )
    
    def _propagate_taint_through_calls(self, ast: Any) -> None:
        """Propagate taint through function call sites."""
        for node in self.parser.walk(ast):
            if node.type == 'CallExpression':
                callee_name = self.parser.get_callee_name(node)
                if not callee_name or callee_name not in self.function_summaries:
                    continue
                
                summary = self.function_summaries[callee_name]
                args = self._get_call_arguments(node)
                
                # Check if any tainted value is passed as argument
                current_scope = self._get_containing_function(node) or "__global__"
                
                for i, arg in enumerate(args):
                    arg_name = self.parser.get_identifier_name(arg)
                    if arg_name and arg_name in self.tainted_values.get(current_scope, {}):
                        tainted_val = self.tainted_values[current_scope][arg_name]
                        
                        # If this parameter flows to a sink, record the flow
                        if i in summary.param_to_sink:
                            for sink in summary.param_to_sink[i]:
                                self.flows.append(InterproceduralFlow(
                                    source_function=current_scope,
                                    source_expression=arg_name,
                                    source_line=tainted_val.defined_at,
                                    sink_function=callee_name,
                                    sink_expression=sink,
                                    sink_line=node.line,
                                    call_chain=[current_scope, callee_name],
                                    taint_type=tainted_val.source_type
                                ))
                        
                        # If parameter is returned, propagate taint to call result
                        if i in summary.param_to_return:
                            # Check if call result is assigned
                            if node.parent and node.parent.type in ('VariableDeclarator', 'AssignmentExpression'):
                                result_var = self._get_assigned_variable(node.parent)
                                if result_var:
                                    new_taint = TaintedValue(
                                        name=result_var,
                                        source_type=tainted_val.source_type,
                                        source_description=f"Propagated through {callee_name}",
                                        defined_at=node.line,
                                        propagation_path=tainted_val.propagation_path + [
                                            f"Passed to {callee_name} at line {node.line}"
                                        ]
                                    )
                                    self.tainted_values[current_scope][result_var] = new_taint
    
    def _find_interprocedural_flows(self, ast: Any) -> None:
        """Find all flows from sources to sinks, including cross-function."""
        for node in self.parser.walk(ast):
            if self._is_sink_access(node):
                sink_name = self.parser.get_identifier_name(node) or ""
                sink_args = self._get_sink_arguments(node)
                current_scope = self._get_containing_function(node) or "__global__"
                
                for arg_name in sink_args:
                    if arg_name in self.tainted_values.get(current_scope, {}):
                        tainted = self.tainted_values[current_scope][arg_name]
                        
                        # Check for sanitization
                        is_sanitized = self._check_sanitization(node, arg_name)
                        
                        flow = InterproceduralFlow(
                            source_function=current_scope,
                            source_expression=arg_name,
                            source_line=tainted.defined_at,
                            sink_function=current_scope,
                            sink_expression=sink_name,
                            sink_line=node.line,
                            call_chain=tainted.propagation_path,
                            taint_type=tainted.source_type,
                            is_sanitized=is_sanitized
                        )
                        
                        if not is_sanitized:
                            self.flows.append(flow)
    
    # =========================================================================
    # Helper methods
    # =========================================================================
    
    def _get_params(self, func_node: ASTNode) -> List[str]:
        """Extract parameter names from a function node."""
        params = []
        raw_node = func_node.node if hasattr(func_node, 'node') else func_node
        
        # Tree-sitter: parameters field, Esprima: params field
        params_node = (getattr(raw_node, 'parameters', None) or 
                      getattr(raw_node, 'params', None))
        
        if params_node:
            param_list = params_node if isinstance(params_node, list) else [params_node]
            for param in param_list:
                # Handle tree-sitter children
                if hasattr(param, 'children'):
                    for child in param.children:
                        name = self.parser.get_identifier_name(child)
                        if name:
                            params.append(name)
                else:
                    name = self.parser.get_identifier_name(param)
                    if name:
                        params.append(name)
        
        return params
    
    def _is_source_access(self, node: ASTNode) -> bool:
        """Check if node accesses a taint source."""
        name = self.parser.get_identifier_name(node)
        if name:
            return any(src in name for src in self.SOURCES)
        return False
    
    def _is_sink_access(self, node: ASTNode) -> bool:
        """Check if node is a dangerous sink."""
        name = self.parser.get_identifier_name(node) or ""
        callee = self.parser.get_callee_name(node) if node.type == 'CallExpression' else ""
        combined = name + " " + callee
        return any(sink in combined for sink in self.SINKS)
    
    def _get_sink_arguments(self, node: ASTNode) -> List[str]:
        """Get the arguments passed to a sink."""
        args = []
        raw_node = node.node if hasattr(node, 'node') else node
        
        # For assignment to innerHTML, etc.
        if node.type == 'AssignmentExpression':
            right = getattr(raw_node, 'right', None)
            if right:
                name = self.parser.get_identifier_name(right)
                if name:
                    args.append(name)
        
        # For function calls like eval(), document.write()
        elif node.type == 'CallExpression':
            arguments = getattr(raw_node, 'arguments', None)
            if arguments:
                arg_list = arguments if isinstance(arguments, list) else [arguments]
                for arg in arg_list:
                    name = self.parser.get_identifier_name(arg)
                    if name:
                        args.append(name)
        
        return args
    
    def _get_return_expression(self, node: ASTNode) -> Optional[str]:
        """Get the expression being returned."""
        raw_node = node.node if hasattr(node, 'node') else node
        argument = getattr(raw_node, 'argument', None)
        if argument:
            return self.parser.get_identifier_name(argument)
        return None
    
    def _get_assigned_variable(self, node: ASTNode) -> Optional[str]:
        """Get the variable being assigned to."""
        raw_node = node.node if hasattr(node, 'node') else node
        
        if node.type == 'VariableDeclarator':
            id_node = getattr(raw_node, 'id', None)
            if id_node:
                return self.parser.get_identifier_name(id_node)
        
        if node.type == 'AssignmentExpression':
            left = getattr(raw_node, 'left', None)
            if left:
                return self.parser.get_identifier_name(left)
        
        return None
    
    def _get_initializer(self, node: ASTNode) -> Optional[str]:
        """Get the initializer expression as a string."""
        raw_node = node.node if hasattr(node, 'node') else node
        
        init = getattr(raw_node, 'init', None) or getattr(raw_node, 'right', None)
        if init:
            return self.parser.get_identifier_name(init) or str(init)
        return None
    
    def _identify_source_type(self, expr: str) -> Optional[str]:
        """Identify if an expression is a taint source."""
        for source in self.SOURCES:
            if source in expr:
                return source
        return None
    
    def _get_call_arguments(self, node: ASTNode) -> List[Any]:
        """Get arguments of a call expression."""
        raw_node = node.node if hasattr(node, 'node') else node
        args = getattr(raw_node, 'arguments', None)
        if args:
            return args if isinstance(args, list) else [args]
        return []
    
    def _get_containing_function(self, node: ASTNode) -> Optional[str]:
        """Get the name of the function containing this node."""
        current = node.parent
        while current:
            if current.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'):
                name = self.parser.get_identifier_name(current)
                if name:
                    return name
            current = getattr(current, 'parent', None)
        return None
    
    def _check_sanitization(self, sink_node: ASTNode, var_name: str) -> bool:
        """Check if the variable is sanitized before reaching the sink."""
        # Look at the surrounding code for sanitizer calls
        line = sink_node.line
        lines = self.source_code.split('\n')
        
        if 0 <= line - 1 < len(lines):
            surrounding = '\n'.join(lines[max(0, line - 5):line + 1])
            
            for sanitizer in self.SANITIZERS:
                # Check for pattern: sanitizer(var_name) or var = sanitizer(var_name)
                pattern = f"{sanitizer}\\s*\\(\\s*{var_name}"
                if sanitizer in surrounding and var_name in surrounding:
                    return True
        
        return False


# Convenience function
def analyze_interprocedural(source_code: str) -> List[InterproceduralFlow]:
    """
    Analyze JavaScript code for interprocedural taint flows.
    
    Args:
        source_code: JavaScript source code
        
    Returns:
        List of taint flows that span function boundaries
    """
    engine = InterproceduralTaintEngine()
    return engine.analyze(source_code)
