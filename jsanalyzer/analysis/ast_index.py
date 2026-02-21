"""
Unified AST Index — Single-pass collection of all AST entities.

Eliminates 3-4 redundant AST walks across engines by building a complete
index in one pass. All engines can then query the index instead of walking
the tree independently.

Performance Impact:
- Replaces O(N * E) walks (N nodes × E engines) with O(N) single walk
- Estimated 20-30% speed improvement on large files
"""

import logging
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class FunctionInfo:
    """Information about a function declaration/expression."""
    name: str
    line: int
    end_line: int
    param_names: List[str]
    is_arrow: bool = False
    is_async: bool = False
    is_generator: bool = False
    is_method: bool = False
    parent_class: Optional[str] = None


@dataclass(slots=True)
class CallInfo:
    """Information about a function/method call."""
    callee: str            # Full callee text (e.g. "document.getElementById")
    line: int
    args_count: int
    args_text: List[str]   # Text of each argument
    is_method_call: bool = False
    receiver: Optional[str] = None  # Object being called on


@dataclass(slots=True)
class AssignmentInfo:
    """Information about a variable assignment."""
    target: str            # Left-hand side identifier
    line: int
    source_text: str       # Right-hand side text
    operator: str = "="    # =, +=, etc.
    is_declaration: bool = False


@dataclass(slots=True)
class StringLitInfo:
    """Information about a string literal."""
    value: str
    line: int
    is_template: bool = False


@dataclass(slots=True)
class IdentifierInfo:
    """Information about an identifier usage."""
    name: str
    line: int


@dataclass(slots=True)
class MemberAccessInfo:
    """Information about a member expression (obj.prop or obj[prop])."""
    full_text: str         # e.g. "document.location.hash"
    object_name: str       # e.g. "document"
    property_name: str     # e.g. "hash"
    line: int
    is_computed: bool = False  # obj[prop] vs obj.prop


class ASTIndex:
    """
    Pre-computed AST index for fast lookups.
    
    Built in a single O(N) walk over the AST, then queried by all engines.
    
    Usage:
        index = ASTIndex.build(parser, shared_ast, source_code)
        # Then pass to engines instead of raw AST
    """
    
    __slots__ = (
        'functions', 'calls', 'assignments', 'strings',
        'identifiers', 'member_accesses', 'identifier_lines',
        '_has_sinks', '_has_sources', '_sink_names', '_source_names',
    )
    
    def __init__(self):
        self.functions: List[FunctionInfo] = []
        self.calls: List[CallInfo] = []
        self.assignments: List[AssignmentInfo] = []
        self.strings: List[StringLitInfo] = []
        self.identifiers: List[IdentifierInfo] = []
        self.member_accesses: List[MemberAccessInfo] = []
        self.identifier_lines: Dict[str, List[int]] = {}
        
        # Cached analysis results
        self._has_sinks: Optional[bool] = None
        self._has_sources: Optional[bool] = None
        self._sink_names: Set[str] = set()
        self._source_names: Set[str] = set()
    
    @classmethod
    def build(cls, parser, shared_ast, source_code: str) -> 'ASTIndex':
        """
        Build a complete AST index in a single pass.
        
        Args:
            parser: ASTParser instance
            shared_ast: Parsed AST (tree-sitter Tree or esprima node)
            source_code: Original source code
            
        Returns:
            Populated ASTIndex
        """
        index = cls()
        
        if shared_ast is None:
            return index
        
        try:
            for node in parser.walk(shared_ast):
                node_type = node.type
                
                # Functions
                if node_type in ('FunctionDeclaration', 'FunctionExpression', 
                                'ArrowFunctionExpression', 'MethodDefinition'):
                    index._index_function(node, source_code)
                
                # Call expressions
                elif node_type == 'CallExpression':
                    index._index_call(node, source_code)
                
                # Assignments
                elif node_type == 'AssignmentExpression':
                    index._index_assignment(node, source_code)
                
                # Variable declarations
                elif node_type == 'VariableDeclarator':
                    index._index_var_declaration(node, source_code)
                
                # String literals
                elif node_type in ('Literal', 'TemplateLiteral'):
                    index._index_string(node, source_code)
                
                # Identifiers
                elif node_type == 'Identifier':
                    index._index_identifier(node)
                
                # Member expressions
                elif node_type == 'MemberExpression':
                    index._index_member_access(node, source_code)
                    
        except Exception as e:
            logger.warning(f"AST indexing error (partial index available): {e}")
        
        logger.debug(
            f"AST Index built: {len(index.functions)} functions, "
            f"{len(index.calls)} calls, {len(index.assignments)} assignments, "
            f"{len(index.strings)} strings, {len(index.member_accesses)} member accesses"
        )
        
        return index
    
    def _index_function(self, node, source_code: str):
        """Extract function information."""
        try:
            node_type = node.type
            name = ""
            params = []
            is_arrow = node_type == 'ArrowFunctionExpression'
            is_method = node_type == 'MethodDefinition'
            
            # Get function name
            if is_method:
                key = node.child_by_field_name('name')
                if key:
                    name = key.text or key.name or ""
            else:
                id_node = node.child_by_field_name('name')
                if id_node:
                    name = id_node.text or id_node.name or ""
            
            # Get parameters
            params_node = node.child_by_field_name('parameters')
            if params_node:
                for child in params_node.named_children:
                    if child.type == 'Identifier':
                        pname = child.text or child.name or ""
                        if pname:
                            params.append(pname)
                    elif child.type in ('assignment_pattern', 'AssignmentPattern'):
                        left = child.child_by_field_name('left')
                        if left:
                            pname = left.text or left.name or ""
                            if pname:
                                params.append(pname)
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            end_line = loc['end']['line'] if loc else line
            
            info = FunctionInfo(
                name=name,
                line=line,
                end_line=end_line,
                param_names=params,
                is_arrow=is_arrow,
                is_method=is_method,
            )
            self.functions.append(info)
            
        except Exception:
            pass
    
    def _index_call(self, node, source_code: str):
        """Extract call expression information."""
        try:
            callee_node = node.child_by_field_name('function')
            if not callee_node:
                # tree-sitter uses 'function' field for callee
                for child in node.named_children:
                    if child.type in ('Identifier', 'MemberExpression', 'member_expression'):
                        callee_node = child
                        break
            
            if not callee_node:
                return
            
            callee_text = callee_node.text or ""
            
            # Get arguments
            args_node = node.child_by_field_name('arguments')
            args_text = []
            args_count = 0
            if args_node:
                for arg in args_node.named_children:
                    arg_text = arg.text or ""
                    if arg_text:
                        args_text.append(arg_text)
                        args_count += 1
            
            # Determine if method call
            is_method = callee_node.type in ('MemberExpression', 'member_expression')
            receiver = None
            if is_method:
                obj_node = callee_node.child_by_field_name('object')
                if obj_node:
                    receiver = obj_node.text or ""
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = CallInfo(
                callee=callee_text,
                line=line,
                args_count=args_count,
                args_text=args_text,
                is_method_call=is_method,
                receiver=receiver,
            )
            self.calls.append(info)
            
        except Exception:
            pass
    
    def _index_assignment(self, node, source_code: str):
        """Extract assignment information."""
        try:
            left = node.child_by_field_name('left')
            right = node.child_by_field_name('right')
            
            if not left:
                return
            
            target = left.text or left.name or ""
            source_text = right.text if right else ""
            
            # Get operator
            operator = "="
            op_node = node.child_by_field_name('operator')
            if op_node:
                operator = op_node.text or "="
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = AssignmentInfo(
                target=target,
                line=line,
                source_text=source_text or "",
                operator=operator,
                is_declaration=False,
            )
            self.assignments.append(info)
            
        except Exception:
            pass
    
    def _index_var_declaration(self, node, source_code: str):
        """Extract variable declaration as an assignment."""
        try:
            id_node = node.child_by_field_name('name')
            init_node = node.child_by_field_name('value')
            
            if not id_node:
                return
            
            target = id_node.text or id_node.name or ""
            source_text = init_node.text if init_node else ""
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = AssignmentInfo(
                target=target,
                line=line,
                source_text=source_text or "",
                operator="=",
                is_declaration=True,
            )
            self.assignments.append(info)
            
        except Exception:
            pass
    
    def _index_string(self, node, source_code: str):
        """Extract string literal information."""
        try:
            is_template = node.type == 'TemplateLiteral'
            value = node.text or ""
            if node.type == 'Literal':
                val = node.value
                if not isinstance(val, str):
                    return  # Skip non-string literals
                value = str(val)
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = StringLitInfo(
                value=value,
                line=line,
                is_template=is_template,
            )
            self.strings.append(info)
            
        except Exception:
            pass
    
    def _index_identifier(self, node):
        """Extract identifier information."""
        try:
            name = node.text or node.name or ""
            if not name:
                return
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = IdentifierInfo(name=name, line=line)
            self.identifiers.append(info)
            
            # Build identifier → lines lookup
            if name not in self.identifier_lines:
                self.identifier_lines[name] = []
            self.identifier_lines[name].append(line)
            
        except Exception:
            pass
    
    def _index_member_access(self, node, source_code: str):
        """Extract member expression information."""
        try:
            full_text = node.text or ""
            
            obj_node = node.child_by_field_name('object')
            prop_node = node.child_by_field_name('property')
            
            object_name = obj_node.text if obj_node else ""
            property_name = prop_node.text if prop_node else ""
            
            is_computed = getattr(node, 'computed', False)
            if isinstance(is_computed, property):
                is_computed = False
            
            loc = node.loc
            line = loc['start']['line'] if loc else 0
            
            info = MemberAccessInfo(
                full_text=full_text or "",
                object_name=object_name or "",
                property_name=property_name or "",
                line=line,
                is_computed=bool(is_computed),
            )
            self.member_accesses.append(info)
            
        except Exception:
            pass
    
    # ── Query methods ──────────────────────────────────────────────
    
    def has_any_sinks(self, sink_names: Set[str]) -> bool:
        """Check if the code contains any known sinks (fast check for early bailout)."""
        if self._has_sinks is not None:
            return self._has_sinks
        
        # Check call callees
        callee_names = {c.callee for c in self.calls}
        # Check member access full text
        member_texts = {m.full_text for m in self.member_accesses}
        
        all_names = callee_names | member_texts
        
        self._has_sinks = bool(all_names & sink_names)
        self._sink_names = all_names & sink_names
        return self._has_sinks
    
    def has_any_sources(self, source_names: Set[str]) -> bool:
        """Check if the code contains any known taint sources (fast check for early bailout)."""
        if self._has_sources is not None:
            return self._has_sources
        
        # Check identifiers
        ident_names = set(self.identifier_lines.keys())
        # Check member accesses
        member_texts = {m.full_text for m in self.member_accesses}
        
        all_names = ident_names | member_texts
        
        self._has_sources = bool(all_names & source_names)
        self._source_names = all_names & source_names
        return self._has_sources
    
    def get_functions_by_name(self, name: str) -> List[FunctionInfo]:
        """Get all functions with the given name."""
        return [f for f in self.functions if f.name == name]
    
    def get_calls_to(self, callee: str) -> List[CallInfo]:
        """Get all calls to the given function/method."""
        return [c for c in self.calls if c.callee == callee or c.callee.endswith('.' + callee)]
    
    def get_identifier_lines(self, name: str) -> List[int]:
        """Get all line numbers where an identifier appears."""
        return self.identifier_lines.get(name, [])
    
    def get_strings_containing(self, substring: str) -> List[StringLitInfo]:
        """Get all string literals containing the given substring."""
        return [s for s in self.strings if substring in s.value]
    
    @property
    def stats(self) -> Dict[str, int]:
        """Get index statistics."""
        return {
            'functions': len(self.functions),
            'calls': len(self.calls),
            'assignments': len(self.assignments),
            'strings': len(self.strings),
            'identifiers': len(self.identifiers),
            'member_accesses': len(self.member_accesses),
            'unique_identifiers': len(self.identifier_lines),
        }
