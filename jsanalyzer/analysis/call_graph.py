"""
Call Graph Generator for JavaScript code reachability analysis.
Determines if vulnerable code is actually reachable (not dead code).
"""

import logging
from typing import Dict, List, Set, Optional, Any
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


@dataclass
class FunctionInfo:
    """Information about a function in the code."""
    name: str
    node: ASTNode
    line: int
    calls: Set[str] = field(default_factory=set)  # Functions this function calls
    called_by: Set[str] = field(default_factory=set)  # Functions that call this
    is_entry_point: bool = False
    is_reachable: bool = False
    is_exported: bool = False
    is_event_handler: bool = False


@dataclass 
class CallGraphNode:
    """Node in the call graph."""
    name: str
    function_info: Optional[FunctionInfo] = None
    children: Set[str] = field(default_factory=set)
    parents: Set[str] = field(default_factory=set)
    depth: int = 0


class CallGraph:
    """
    Call Graph for JavaScript code analysis.
    
    Builds a graph of function calls to determine:
    - Which functions are reachable from entry points
    - Which code is dead (unreachable)
    - The call chain to vulnerable code
    """
    
    # Known entry point patterns
    ENTRY_POINTS = {
        'DOMContentLoaded', 'load', 'click', 'submit', 'change',
        'keyup', 'keydown', 'mouseover', 'mouseout', 'scroll',
        'ready', 'init', 'initialize', 'main', 'start', 'run'
    }
    
    def __init__(self):
        self.parser = ASTParser()
        self.functions: Dict[str, FunctionInfo] = {}
        self.nodes: Dict[str, CallGraphNode] = {}
        self.entry_points: Set[str] = set()
        self.source_code: str = ""
    
    def build(self, ast: Any) -> 'CallGraph':
        """
        Build call graph from AST.
        
        Args:
            ast: Parsed AST
        
        Returns:
            Self for chaining
        """
        self.functions = {}
        self.nodes = {}
        self.entry_points = set()
        
        if not ast:
            logger.warning("No AST provided for call graph")
            return self
        
        # Phase 1: Collect all function declarations
        self._collect_functions(ast)
        
        # Phase 2: Collect function calls within each function
        self._collect_calls(ast)
        
        # Phase 3: Identify entry points
        self._identify_entry_points(ast)
        
        # Phase 4: Build graph and determine reachability
        self._build_graph()
        self._compute_reachability()
        
        logger.debug(f"Call graph: {len(self.functions)} functions, {len(self.entry_points)} entry points")
        return self
    
    def _collect_functions(self, ast: Any) -> None:
        """Collect all function declarations and expressions."""
        for node in self.parser.walk(ast):
            func_name = None
            is_exported = False
            
            if node.type == 'FunctionDeclaration':
                id_node = self.parser.get_node_field(node, 'id') or self.parser.get_node_field(node, 'name')
                if id_node:
                    func_name = self.parser.get_identifier_name(id_node)
            
            elif node.type == 'FunctionExpression':
                # Check if assigned to variable
                if node.parent and node.parent.type == 'VariableDeclarator':
                    id_node = self.parser.get_node_field(node.parent, 'id') or self.parser.get_node_field(node.parent, 'name')
                    if id_node:
                        func_name = self.parser.get_identifier_name(id_node)
                elif node.parent and node.parent.type == 'AssignmentExpression':
                    left_node = self.parser.get_node_field(node.parent, 'left')
                    if left_node:
                        func_name = self.parser.get_identifier_name(left_node)
            
            elif node.type == 'ArrowFunctionExpression':
                if node.parent and node.parent.type == 'VariableDeclarator':
                    id_node = self.parser.get_node_field(node.parent, 'id') or self.parser.get_node_field(node.parent, 'name')
                    if id_node:
                        func_name = self.parser.get_identifier_name(id_node)
            
            elif node.type == 'MethodDefinition':
                key_node = self.parser.get_node_field(node, 'key')
                if key_node:
                    func_name = self.parser.get_identifier_name(key_node)
            
            if func_name:
                self.functions[func_name] = FunctionInfo(
                    name=func_name,
                    node=node,
                    line=node.line,
                    is_exported=is_exported
                )
    
    def _collect_calls(self, ast: Any) -> None:
        """Collect function calls within each function."""
        current_function: Optional[str] = None
        
        for node in self.parser.walk(ast):
            # Track current function context
            if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'):
                func_name = self._get_function_name(node)
                if func_name and func_name in self.functions:
                    current_function = func_name
            
            # Track function calls
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee and current_function:
                    # Add to caller's call list
                    if current_function in self.functions:
                        self.functions[current_function].calls.add(callee)
                    # Add to callee's called_by list (if known function)
                    if callee in self.functions:
                        self.functions[callee].called_by.add(current_function)
    
    def _identify_entry_points(self, ast: Any) -> None:
        """Identify entry point functions."""
        for node in self.parser.walk(ast):
            # Event listeners
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee and 'addEventListener' in callee:
                    # Find the callback function
                    args = self.parser.get_node_children(node, 'arguments')
                    if len(args) >= 2:
                        callback = args[1]
                        callback_name = self.parser.get_identifier_name(callback)
                        if callback_name and callback_name in self.functions:
                            self.functions[callback_name].is_entry_point = True
                            self.functions[callback_name].is_event_handler = True
                            self.entry_points.add(callback_name)
            
            # IIFE (Immediately Invoked Function Expression)
            if node.type == 'CallExpression':
                callee_node = self.parser.get_node_field(node, 'callee')
                if callee_node:
                    callee_type = getattr(callee_node, 'type', None)
                    if callee_type in ('FunctionExpression', 'ArrowFunctionExpression'):
                        # IIFE - the function is called immediately
                        func_name = f"__iife_{node.line}"
                        self.entry_points.add(func_name)
        
        # Check for common entry point names
        for func_name, func_info in self.functions.items():
            name_lower = func_name.lower()
            if any(ep in name_lower for ep in ['init', 'main', 'start', 'ready', 'load']):
                func_info.is_entry_point = True
                self.entry_points.add(func_name)
            
            # Functions not called by anyone might be entry points (exported/global)
            if not func_info.called_by:
                func_info.is_entry_point = True
                self.entry_points.add(func_name)
    
    def _build_graph(self) -> None:
        """Build the call graph nodes."""
        for func_name, func_info in self.functions.items():
            self.nodes[func_name] = CallGraphNode(
                name=func_name,
                function_info=func_info,
                children=func_info.calls.copy(),
                parents=func_info.called_by.copy()
            )
    
    def _compute_reachability(self) -> None:
        """Compute which functions are reachable from entry points."""
        visited: Set[str] = set()
        
        def dfs(func_name: str, depth: int = 0) -> None:
            if func_name in visited:
                return
            visited.add(func_name)
            
            if func_name in self.functions:
                self.functions[func_name].is_reachable = True
            if func_name in self.nodes:
                self.nodes[func_name].depth = depth
            
            # Visit called functions
            if func_name in self.functions:
                for called in self.functions[func_name].calls:
                    dfs(called, depth + 1)
        
        # Start DFS from all entry points
        for entry in self.entry_points:
            dfs(entry)
    
    def _get_function_name(self, node: ASTNode) -> Optional[str]:
        """Get function name from function node."""
        if not node or not node.node:
            return None
            
        n = node.node
        
        # Handle different AST structures (esprima vs tree-sitter)
        try:
            # Try esprima-style access first
            if hasattr(n, 'id') and n.id:
                # Check if id is an object with name attribute
                if hasattr(n.id, 'name'):
                    return n.id.name
                # tree-sitter may have id as integer or other type
                elif isinstance(n.id, (int, str)):
                    return str(n.id) if n.id else None
            
            # Check parent for variable declarator
            if node.parent:
                if node.parent.type == 'VariableDeclarator' and hasattr(node.parent.node, 'id'):
                    return self.parser.get_identifier_name(node.parent.node.id)
        except (AttributeError, TypeError):
            # Silently handle AST structure differences
            pass
            
        return None
    
    def is_reachable(self, line: int) -> bool:
        """Check if code at a specific line is reachable."""
        for func_info in self.functions.values():
            if func_info.line <= line:
                # Find the function containing this line
                func_end = self._estimate_function_end(func_info)
                if line <= func_end:
                    return func_info.is_reachable
        # Code outside functions is considered reachable (global scope)
        return True
    
    def _estimate_function_end(self, func_info: FunctionInfo) -> int:
        """Estimate where a function ends."""
        if not func_info.node.loc:
            return func_info.line + 100  # Fallback
        return func_info.node.loc.get('end', {}).get('line', func_info.line + 100)
    
    def is_function_reachable(self, func_name: str) -> bool:
        """Check if a function is reachable."""
        if func_name in self.functions:
            return self.functions[func_name].is_reachable
        return True  # Unknown functions assumed reachable
    
    def get_call_chain(self, func_name: str) -> List[str]:
        """Get the call chain to reach a function from entry points."""
        if func_name not in self.functions:
            return []
        
        # BFS to find shortest path from any entry point
        from collections import deque
        
        queue = deque([(func_name, [func_name])])
        visited = {func_name}
        
        while queue:
            current, path = queue.popleft()
            
            if current in self.entry_points:
                return list(reversed(path))
            
            if current in self.functions:
                for caller in self.functions[current].called_by:
                    if caller not in visited:
                        visited.add(caller)
                        queue.append((caller, path + [caller]))
        
        return []
    
    def get_dead_code_functions(self) -> List[str]:
        """Get list of unreachable (dead) functions."""
        return [name for name, info in self.functions.items() if not info.is_reachable]
    
    def get_stats(self) -> Dict[str, Any]:
        """Get call graph statistics."""
        reachable = sum(1 for f in self.functions.values() if f.is_reachable)
        return {
            "total_functions": len(self.functions),
            "entry_points": len(self.entry_points),
            "reachable_functions": reachable,
            "dead_functions": len(self.functions) - reachable
        }
