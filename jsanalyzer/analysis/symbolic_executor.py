"""
Symbolic Execution Engine — Solves Flaw #1 (Pattern-Bias)
==========================================================

Instead of pattern-matching on code like:
    sendToServer(wrapper(secret))

Track ABSTRACT VALUES through execution:
    v1 = abstract_value("user-controlled")
    v2 = wrapper(v1)           # Still "user-controlled"
    v3 = sendToServer(v2)      # Leak!

Key features:
- Path-sensitive execution (if/else branches)
- Abstract value propagation (taint survives transforms)
- Return value tracking (no loss across function calls)
- Phi nodes for branch merging (SSA-style)

This is NOT full symbolic execution (constraint solving), but
"Abstract Interpretation" - sufficient for security analysis.
"""

import logging
from enum import Enum
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


class AbstractValueType(Enum):
    """Rich abstract value types — not just tainted/clean."""
    LITERAL = "literal"                  # Known constant: "foo", 42
    RAW_INPUT = "raw_input"              # Direct user input, untouched
    USER_CONTROLLED = "user_controlled"  # From URL, DOM, postMessage, etc.
    DERIVED = "derived"                  # Derived from another value (benign transform)
    TRANSFORMED = "transformed"          # Security-relevant transformation applied
    SANITIZED = "sanitized"              # Passed through sanitizer
    TAINTED_AFTER_SANITIZATION = "tainted_after_sanitization"  # Sanitizer bypassed or insufficient
    TRUSTED = "trusted"                  # From internal config, constants
    UNKNOWN = "unknown"                  # Can't determine statically
    PHI = "phi"                         # Merge of multiple values (if/else)


class TrustLevel(Enum):
    """Trust level for security decisions."""
    TRUSTED = 3
    SEMI_TRUSTED = 2
    UNTRUSTED = 1


class OriginType(Enum):
    """Structured origin types (not bare strings)."""
    URL = "URL"                # URL parameters, location.*, document.referrer
    DOM = "DOM"                # postMessage, event.data, DOM element values
    STORAGE = "STORAGE"        # localStorage, sessionStorage, cookies, IndexedDB
    API = "API"                # fetch, axios, XMLHttpRequest responses
    THIRD_PARTY = "THIRD_PARTY"  # eval, Function(), JSON.parse of untrusted
    USER_ACTION = "USER_ACTION"  # Input fields, form data, file uploads
    LITERAL = "LITERAL"        # Known constant
    UNKNOWN = "UNKNOWN"        # Cannot determine


@dataclass
class OriginChain:
    """
    Tracks composed origin history: URL → STORAGE → DOM.
    
    Example: A URL parameter stored in localStorage, then read by another page component.
    """
    origins: List[str] = field(default_factory=list)
    
    def add(self, origin: str):
        self.origins.append(origin)
    
    @property
    def initial_origin(self) -> str:
        return self.origins[0] if self.origins else "UNKNOWN"
    
    @property
    def current_origin(self) -> str:
        return self.origins[-1] if self.origins else "UNKNOWN"
    
    def __str__(self) -> str:
        return " → ".join(self.origins) if self.origins else "UNKNOWN"


# Sink-specific trust requirements
SINK_TRUST_REQUIREMENTS: Dict[str, TrustLevel] = {
    # HTML sinks — need full sanitization
    'innerhtml': TrustLevel.TRUSTED,
    'outerhtml': TrustLevel.TRUSTED,
    'document.write': TrustLevel.TRUSTED,
    'insertadjacenthtml': TrustLevel.TRUSTED,
    # URL sinks — encoding may suffice
    'location.href': TrustLevel.SEMI_TRUSTED,
    'window.open': TrustLevel.SEMI_TRUSTED,
    'location.assign': TrustLevel.SEMI_TRUSTED,
    # SQL/command sinks — parameterization needed
    'exec': TrustLevel.TRUSTED,
    'eval': TrustLevel.TRUSTED,
    # Network sinks — any taint is dangerous
    'fetch': TrustLevel.TRUSTED,
    'xmlhttprequest.open': TrustLevel.TRUSTED,
}


@dataclass
class AbstractValue:
    """
    An abstract value representing what we know about a variable.
    
    ENHANCED (Fixes Flaw #2):
      - Rich origin labels: URL | DOM | STORAGE | API | THIRD_PARTY
      - Constraint tracking for deep symbolic execution
      - Transformation chain preservation
    
    Example:
        url_param = new URLSearchParams().get('id')  # USER_CONTROLLED, UNTRUSTED, origin=URL
        transformed = encode(url_param)              # DERIVED, SEMI_TRUSTED, transformations=["encode"]
        safe = DOMPurify.sanitize(transformed)       # SANITIZED, TRUSTED, transformations=["encode", "sanitize"]
    """
    
    value_type: AbstractValueType
    origin: str                         # Rich labels: "URL", "DOM", "STORAGE", "API", "THIRD_PARTY"
    trust_level: TrustLevel
    source_line: int
    transformations: List[str] = field(default_factory=list)  # ["encode", "wrapper"]
    parent_values: List['AbstractValue'] = field(default_factory=list)  # For PHI nodes
    constraints: List[Any] = field(default_factory=list)  # Constraint tracking
    origin_chain: Optional[Any] = None  # OriginChain for composed origin tracking
    
    def is_tainted(self, sink_name: Optional[str] = None) -> bool:
        """Is this value potentially dangerous for a given sink?"""
        tainted_types = {
            AbstractValueType.RAW_INPUT,
            AbstractValueType.USER_CONTROLLED,
            AbstractValueType.DERIVED,
            AbstractValueType.TRANSFORMED,
            AbstractValueType.TAINTED_AFTER_SANITIZATION,
            AbstractValueType.UNKNOWN,
            AbstractValueType.PHI,
        }
        
        if self.value_type not in tainted_types:
            return False
        
        # Sink-specific trust check: a value safe for URL sinks may be
        # dangerous for HTML sinks
        if sink_name:
            required_trust = SINK_TRUST_REQUIREMENTS.get(sink_name.lower())
            if required_trust and self.trust_level.value >= required_trust.value:
                return False  # Trust level sufficient for this sink
        
        # PHI nodes: only tainted if ANY branch value is tainted
        if self.value_type == AbstractValueType.PHI and self.parent_values:
            return any(v.is_tainted(sink_name) for v in self.parent_values)
        
        return self.trust_level == TrustLevel.UNTRUSTED or (
            self.trust_level == TrustLevel.SEMI_TRUSTED and
            self.value_type in {AbstractValueType.RAW_INPUT, AbstractValueType.USER_CONTROLLED,
                                AbstractValueType.TAINTED_AFTER_SANITIZATION}
        )
    
    def derive(self, transform: str) -> 'AbstractValue':
        """Create derived value after transformation with rich type tracking."""
        new_trust = self.trust_level
        new_type = AbstractValueType.DERIVED
        
        transform_lower = transform.lower()
        
        # Sanitizers upgrade trust
        if transform_lower in SANITIZERS:
            new_trust = TrustLevel.TRUSTED
            new_type = AbstractValueType.SANITIZED
        # Encoders are security-relevant transforms — SEMI_TRUSTED
        elif transform_lower in ENCODERS:
            new_trust = TrustLevel.SEMI_TRUSTED
            new_type = AbstractValueType.TRANSFORMED
        # Wrappers / IIFE / identity transforms — stay DERIVED, keep trust
        elif transform_lower in IDENTITY_TRANSFORMS:
            new_type = AbstractValueType.DERIVED  # Benign wrapper
        # Unknown transforms on tainted data — mark as TRANSFORMED
        elif self.is_tainted():
            new_type = AbstractValueType.TRANSFORMED
        
        # Track origin chain
        chain = None
        if self.origin_chain:
            chain = OriginChain(origins=self.origin_chain.origins.copy())
            chain.add(f"transform:{transform}")
        
        return AbstractValue(
            value_type=new_type,
            origin=self.origin,
            trust_level=new_trust,
            source_line=self.source_line,
            transformations=self.transformations + [transform],
            parent_values=[self],
            origin_chain=chain
        )
    
    def retaint(self, reason: str) -> 'AbstractValue':
        """Mark a sanitized value as re-tainted (sanitizer bypass/insufficient)."""
        return AbstractValue(
            value_type=AbstractValueType.TAINTED_AFTER_SANITIZATION,
            origin=self.origin,
            trust_level=TrustLevel.UNTRUSTED,
            source_line=self.source_line,
            transformations=self.transformations + [f"retaint:{reason}"],
            parent_values=[self],
            origin_chain=self.origin_chain
        )
    
    @staticmethod
    def merge(values: List['AbstractValue']) -> 'AbstractValue':
        """Merge multiple values (from if/else branches)."""
        if not values:
            return AbstractValue(
                value_type=AbstractValueType.UNKNOWN,
                origin="unknown",
                trust_level=TrustLevel.UNTRUSTED,
                source_line=0
            )
        
        # If ANY value is tainted, merge is tainted
        if any(v.is_tainted() for v in values):
            most_dangerous = min(values, key=lambda v: v.trust_level.value)
            return AbstractValue(
                value_type=AbstractValueType.PHI,
                origin=most_dangerous.origin,
                trust_level=most_dangerous.trust_level,
                source_line=values[0].source_line,
                parent_values=values
            )
        
        return values[0]


# Known sanitizers (upgrade to TRUSTED)
SANITIZERS = frozenset([
    'dompurify.sanitize', 'sanitize', 'purify', 'escape',
    'sanitizehtml', 'xss', 'validator.escape', 'he.encode',
    'bleach.clean', 'strip_tags', 'htmlentities'
])

# Known encoders (upgrade to SEMI_TRUSTED)
ENCODERS = frozenset([
    'encodeuricomponent', 'encodeuri', 'btoa', 'escape',
    'json.stringify', 'base64', 'encodehtml', 'urlencode'
])

# Identity transforms that don't affect taint or trust
IDENTITY_TRANSFORMS = frozenset([
    'tostring', 'valueof', 'trim', 'tolowercase', 'touppercase',
    'slice', 'substring', 'substr', 'concat', 'split', 'join',
    'parseint', 'parsefloat', 'number', 'string', 'boolean',
    'array.from', 'object.assign', 'object.keys', 'object.values',
])

# User-controlled sources with rich origin labels (Flaw #2 fix)
USER_SOURCES = {
    'location.search': 'URL',
    'location.hash': 'URL',
    'location.href': 'URL',
    'location.pathname': 'URL',
    'document.cookie': 'STORAGE',
    'document.referrer': 'URL',
    'postmessage': 'DOM',
    'localstorage': 'STORAGE',
    'sessionstorage': 'STORAGE',
    'indexeddb': 'STORAGE',
    'event.data': 'DOM',
    'message.data': 'DOM',
    'fetch': 'API',
    'axios': 'API',
    'xmlhttprequest': 'API',
}

# API patterns that return user-controlled data (Enhanced)
USER_SOURCE_APIS = {
    'urlsearchparams': 'URL',
    'geturlparameter': 'URL',
    'getitem': 'STORAGE',  # localStorage.getItem, sessionStorage.getItem
    'getparameter': 'URL',
    'getquerystring': 'URL',
    'json.parse': 'THIRD_PARTY',  # Parsing untrusted data
    'eval': 'THIRD_PARTY',
    'function': 'THIRD_PARTY',
}


@dataclass
class ExecutionState:
    """State of symbolic execution at a point in the program.
    
    ENHANCED (Fixes Flaw #1):
      - Constraint-based path conditions (not just boolean)
      - Tracks implications and conflicts
    """
    
    # Current symbolic memory: var_name -> AbstractValue
    memory: Dict[str, AbstractValue] = field(default_factory=dict)
    
    # Path condition (ENHANCED: constraint-based tracking)
    path_condition: List[str] = field(default_factory=list)  # Legacy
    path_constraints: Any = None  # ENHANCED: ConstraintSet for deep analysis
    
    # Current scope depth
    scope_depth: int = 0
    
    # Track tainted variables for fast lookup
    tainted_vars: Set[str] = field(default_factory=set)
    
    def copy(self) -> 'ExecutionState':
        """Deep copy for branching — preserves constraints and taint."""
        new_state = ExecutionState(
            memory=self.memory.copy(),
            path_condition=self.path_condition.copy(),
            scope_depth=self.scope_depth,
            tainted_vars=self.tainted_vars.copy()
        )
        # Copy path constraints if present
        if self.path_constraints:
            new_state.path_constraints = self.path_constraints.copy()
        return new_state
    
    def merge_with(self, other: 'ExecutionState') -> 'ExecutionState':
        """Merge two execution states (after if/else) — preserving taint and constraints."""
        merged = ExecutionState(scope_depth=self.scope_depth)
        
        # Merge memory with PHI nodes
        all_vars = set(self.memory.keys()) | set(other.memory.keys())
        for var in all_vars:
            if var in self.memory and var in other.memory:
                merged.memory[var] = AbstractValue.merge([
                    self.memory[var],
                    other.memory[var]
                ])
            elif var in self.memory:
                merged.memory[var] = self.memory[var]
            else:
                merged.memory[var] = other.memory[var]
        
        # Merge tainted vars: union (conservative — if tainted in any branch, tainted after merge)
        merged.tainted_vars = self.tainted_vars | other.tainted_vars
        
        # Merge path constraints: intersection (constraints that hold in both branches)
        if self.path_constraints and other.path_constraints:
            merged.path_constraints = self.path_constraints.merge_with(other.path_constraints)
        elif self.path_constraints:
            merged.path_constraints = self.path_constraints.copy()
        elif other.path_constraints:
            merged.path_constraints = other.path_constraints.copy()
        
        return merged


class SymbolicExecutor:
    """
    Symbolic execution engine for tracking abstract values.
    
    Usage:
        executor = SymbolicExecutor()
        state = executor.execute(ast, source_code)
        
        # Check if 'userData' is tainted
        if 'userData' in state.memory:
            value = state.memory['userData']
            if value.is_tainted():
                print(f"Tainted value from {value.origin}")
    """
    
    def __init__(self):
        self.parser = ASTParser()
        
        # Initialize constraint extractor for deep symbolic execution
        try:
            from jsanalyzer.analysis.constraint_tracker import ConstraintExtractor
            self.constraint_extractor = ConstraintExtractor(self.parser)
            logger.debug("Constraint tracking enabled for deep symbolic execution")
        except Exception as e:
            logger.warning(f"Constraint tracking unavailable: {e}")
            self.constraint_extractor = None
        
        # Initialize constraint propagator for symbolic execution
        try:
            from jsanalyzer.analysis.constraint_tracker import ConstraintPropagator
            self.constraint_propagator = ConstraintPropagator()
            logger.debug("Constraint propagation enabled for deep symbolic execution")
        except Exception as e:
            logger.debug(f"Constraint propagation unavailable: {e}")
            self.constraint_propagator = None
    
    def execute(self, ast: Any, source_code: str) -> ExecutionState:
        """
        Symbolically execute AST and return final execution state.
        
        This is a single-path execution (no full path exploration).
        Branches are merged using PHI nodes.
        """
        state = ExecutionState()
        
        # Handle tree-sitter Tree object (get root_node)
        if hasattr(ast, 'root_node'):
            ast = ast.root_node
        
        # Track processed if statements to avoid double processing
        self._processed_ifs = set()
        
        # Traverse all nodes
        for node in self.parser.walk(ast):
            node_type = getattr(node, 'type', None)
            
            # If we hit an if statement, handle it specially
            if node_type == 'IfStatement':
                node_id = id(node)
                if node_id not in self._processed_ifs:
                    self._processed_ifs.add(node_id)
                    self._execute_if_with_merge(node, state, source_code)
            # For other nodes, process normally if not inside a processed if
            elif not self._is_child_of_processed_if(node):
                self._execute_node(node, state, source_code)
        
        return state
    
    def _is_child_of_processed_if(self, node: Any) -> bool:
        """Check if node is a child of an if statement we already processed."""
        # Walk up the parent chain to check if any parent is a processed if
        current = node
        while current:
            # Check if current node is a processed if
            if id(current) in self._processed_ifs:
                return True
            
            # Move to parent
            if hasattr(current, 'parent'):
                current = current.parent
            else:
                break
        
        return False
    
    def _execute_if_with_merge(self, if_node: Any, state: ExecutionState, source: str):
        """Execute if statement with proper branch merging."""
        # Execute the condition (may have side effects)
        test = None
        if hasattr(if_node, 'child_by_field_name'):
            test = if_node.child_by_field_name('condition')
        if not test:
            test = getattr(if_node, 'test', None)
        
        if test:
            self._execute_node(test, state, source)
        
        # ── DEEP SYMBOLIC EXECUTION: Constraint extraction + propagation ──
        branch_constraint = None
        if test and self.constraint_extractor:
            try:
                branch_constraint = self.constraint_extractor.extract_from_condition(test)
                if branch_constraint:
                    logger.debug(f"Extracted branch constraint: {branch_constraint}")
                    if not hasattr(state, '_extracted_constraints'):
                        state._extracted_constraints = []
                    state._extracted_constraints.append(branch_constraint)
            except Exception as e:
                logger.debug(f"Constraint extraction failed: {e}")
        
        # Create separate states for then/else
        then_state = state.copy()
        else_state = state.copy()
        
        # Propagate constraints into branches using ConstraintPropagator
        if branch_constraint:
            try:
                from jsanalyzer.analysis.constraint_tracker import ConstraintSet
                
                # True branch: condition holds
                if not then_state.path_constraints:
                    then_state.path_constraints = ConstraintSet()
                then_state.path_constraints.add(branch_constraint)
                
                # False branch: negated condition holds
                if not else_state.path_constraints:
                    else_state.path_constraints = ConstraintSet()
                else_state.path_constraints.add(branch_constraint.negate())
                
                # Use propagator to narrow variable constraints in each branch
                if self.constraint_propagator:
                    self.constraint_propagator.push_scope(branch_constraint)
                
                logger.debug(f"Path constraints: true={len(then_state.path_constraints)}, "
                           f"false={len(else_state.path_constraints)}")
            except Exception as e:
                logger.debug(f"Path constraint tracking failed: {e}")
        
        # Execute then branch
        consequent = None
        if hasattr(if_node, 'child_by_field_name'):
            consequent = if_node.child_by_field_name('consequence')
        if not consequent:
            consequent = getattr(if_node, 'consequent', None)
        
        if consequent:
            # Walk and execute all nodes in the consequent
            for node in self.parser.walk(consequent):
                node_type = getattr(node, 'type', None)
                # Filter out structural nodes: statement_block and punctuation
                if node_type not in {'statement_block', '{', '}'}:
                    self._execute_node(node, then_state, source)
        
        # Execute else branch  
        alternate = None
        if hasattr(if_node, 'child_by_field_name'):
            alternate = if_node.child_by_field_name('alternative')
        if not alternate:
            alternate = getattr(if_node, 'alternate', None)
        
        if alternate:
            # Walk and execute all nodes in the alternate
            for node in self.parser.walk(alternate):
                node_type = getattr(node, 'type', None)
                # Filter out structural nodes: else_clause, statement_block, else keyword, punctuation
                if node_type not in {'else_clause', 'statement_block', '{', '}', 'else'}:
                    self._execute_node(node, else_state, source)
        
        # Pop propagator scope after then-branch execution
        if branch_constraint and self.constraint_propagator:
            try:
                self.constraint_propagator.pop_scope()
            except Exception:
                pass
        
        # Merge states back - properly update parent state
        merged = then_state.merge_with(else_state)
        
        # Update all variables in merged state
        for var_name, var_value in merged.memory.items():
            state.memory[var_name] = var_value
        
        # Propagate tainted vars back to parent state
        state.tainted_vars |= merged.tainted_vars
        
        # Merge path constraints back
        if merged.path_constraints:
            if not state.path_constraints:
                from jsanalyzer.analysis.constraint_tracker import ConstraintSet
                state.path_constraints = ConstraintSet()
            state.path_constraints.add_all(merged.path_constraints)
        
        logger.debug(
            f"Branch merge complete: then={len(then_state.memory)}, "
            f"else={len(else_state.memory)}, merged={len(merged.memory)} variables, "
            f"tainted={len(state.tainted_vars)}"
        )
    
    def _execute_node(self, node: Any, state: ExecutionState, source: str) -> Optional[AbstractValue]:
        """
        Execute a single AST node, updating state.
        Returns the abstract value of this expression (if any).
        
        Note: This is called for each node during walk(), so we don't recurse into children.
        """
        if not node:
            return None
        
        # Get node type (works with both ASTNode wrapper and raw nodes)
        node_type = getattr(node, 'type', None)
        if not node_type:
            return None
        
        # Literal values
        if node_type in {'Literal', 'StringLiteral', 'NumericLiteral', 'BooleanLiteral'}:
            return AbstractValue(
                value_type=AbstractValueType.LITERAL,
                origin="literal",
                trust_level=TrustLevel.TRUSTED,
                source_line=getattr(node, 'line', 0)
            )
        
        # Identifiers (variable reads)
        if node_type == 'Identifier':
            var_name = getattr(node, 'name', None) or getattr(node, 'text', '')
            if var_name in state.memory:
                return state.memory[var_name]
            # Unknown variable - assume unknown
            return AbstractValue(
                value_type=AbstractValueType.UNKNOWN,
                origin="unknown",
                trust_level=TrustLevel.UNTRUSTED,
                source_line=getattr(node, 'line', 0)
            )
        
        # Member expressions (object.property)
        if node_type == 'MemberExpression':
            member_str = self._get_member_string(node, source)
            
            # Check if it's a user source
            member_lower = member_str.lower()
            for source_pattern, origin in USER_SOURCES.items():
                if source_pattern in member_lower:
                    chain = OriginChain(origins=[origin])
                    return AbstractValue(
                        value_type=AbstractValueType.RAW_INPUT,
                        origin=origin,
                        trust_level=TrustLevel.UNTRUSTED,
                        source_line=getattr(node, 'line', 0),
                        origin_chain=chain
                    )
            
            # Otherwise, get the object and propagate its value
            obj_node = None
            if hasattr(node, 'child_by_field_name'):
                obj_node = node.child_by_field_name('object')
            if not obj_node:
                obj_node = getattr(node, 'object', None)
            
            if obj_node:
                obj_value = self._execute_node(obj_node, state, source)
                # If object is tainted, property access preserves taint
                if obj_value and obj_value.is_tainted():
                    return obj_value.derive(f"access:{member_str}")
                return obj_value if obj_value else AbstractValue(
                    value_type=AbstractValueType.UNKNOWN,
                    origin="object",
                    trust_level=TrustLevel.SEMI_TRUSTED,
                    source_line=getattr(node, 'line', 0)
                )
            
            return AbstractValue(
                value_type=AbstractValueType.UNKNOWN,
                origin="object",
                trust_level=TrustLevel.SEMI_TRUSTED,
                source_line=getattr(node, 'line', 0)
            )
        
        # Call expressions (function calls)
        if node_type == 'CallExpression':
            result = self._execute_call(node, state, source)
            
            # Special handling: if the callee is also a call expression (chained calls)
            # like new URLSearchParams(location.search).get('id')
            # We need to check if the object being called on is tainted
            callee = None
            if hasattr(node, 'child_by_field_name'):
                callee = node.child_by_field_name('function')
            if not callee:
                callee = getattr(node, 'callee', None)
        
        # P2: Await expressions (async/await handling)
        if node_type in ('AwaitExpression', 'await_expression'):
            # Unwrap await to analyze the inner expression
            argument = None
            if hasattr(node, 'child_by_field_name'):
                argument = node.child_by_field_name('argument')
            if not argument:
                argument = getattr(node, 'argument', None)
            
            if argument:
                # Execute the awaited expression and propagate its taint
                inner_value = self._execute_node(argument, state, source)
                if inner_value:
                    # await expr preserves taint from the promise
                    return inner_value.derive("await")
            
            return AbstractValue(
                value_type=AbstractValueType.UNKNOWN,
                origin="await",
                trust_level=TrustLevel.SEMI_TRUSTED,
                source_line=getattr(node, 'line', 0)
            )
            
            if callee:
                callee_type = getattr(callee, 'type', None)
                if callee_type == 'MemberExpression':
                    # This is obj.method() - check if obj is tainted
                    obj = None
                    if hasattr(callee, 'child_by_field_name'):
                        obj = callee.child_by_field_name('object')
                    if not obj:
                        obj = getattr(callee, 'object', None)
                    
                    if obj:
                        obj_value = self._execute_node(obj, state, source)
                        # If object is tainted and method is a getter, preserve taint
                        if obj_value and obj_value.is_tainted():
                            method_name = self._get_member_string(callee, source).split('.')[-1]
                            if method_name.lower() in ['get', 'getitem', 'item', 'value', 'parse']:
                                # Preserve taint through getter methods
                                return obj_value.derive(method_name)
            
            return result
        
        # New expressions (constructors)
        if node_type == 'NewExpression':
            return self._execute_new(node, state, source)
        
        # Variable declarator (the actual x = value part)
        if node_type == 'VariableDeclarator':
            var_id = None
            init_node = None
            
            if hasattr(node, 'child_by_field_name'):
                var_id = node.child_by_field_name('name')
                init_node = node.child_by_field_name('value')
            
            if not var_id:
                var_id = getattr(node, 'id', None)
            if not init_node:
                init_node = getattr(node, 'init', None)
            
            var_name = None
            if var_id:
                var_name = getattr(var_id, 'name', None) or getattr(var_id, 'text', '')
            
            if var_name and init_node:
                value = self._execute_node(init_node, state, source)
                if value:
                    state.memory[var_name] = value
                    # Track tainted variables
                    if value.is_tainted():
                        state.tainted_vars.add(var_name)
                    # Constraint propagation: track assignment + extract constraints
                    if self.constraint_propagator:
                        try:
                            # If RHS is a comparison/logical expression, extract as constraint
                            constraint_result = self.constraint_extractor.extract_from_assignment(node) if self.constraint_extractor else None
                            if constraint_result:
                                _, constraint = constraint_result
                                self.constraint_propagator.record_assignment(var_name, constraint=constraint)
                            elif value.origin != 'literal':
                                # Track which variable it was assigned from
                                init_text = getattr(init_node, 'text', b'')
                                if isinstance(init_text, bytes):
                                    init_text = init_text.decode()
                                if init_text in state.memory:
                                    self.constraint_propagator.record_assignment(var_name, source_var=init_text)
                        except Exception as e:
                            logger.debug(f"Constraint propagation for {var_name} failed: {e}")
                    logger.debug(f"Stored {var_name} = {value.value_type.value}")
            return None
        
        # Assignment
        if node_type == 'AssignmentExpression':
            # Use field-based access for tree-sitter
            left = None
            right = None
            if hasattr(node, 'child_by_field_name'):
                left = node.child_by_field_name('left')
                right = node.child_by_field_name('right')
            else:
                left = getattr(node, 'left', None)
                right = getattr(node, 'right', None)
            
            right_value = self._execute_node(right, state, source) if right else None
            
            if left:
                left_type = getattr(left, 'type', None)
                if left_type == 'Identifier' and right_value:
                    var_name = None
                    if hasattr(left, 'text'):
                        var_text = left.text
                        var_name = var_text.decode('utf8') if isinstance(var_text, bytes) else var_text
                    else:
                        var_name = getattr(left, 'name', None)
                    
                    if var_name:
                        state.memory[var_name] = right_value
                        # Track taint on assignment
                        if right_value.is_tainted():
                            state.tainted_vars.add(var_name)
                        # Propagate constraints through assignment
                        if self.constraint_propagator and right:
                            try:
                                right_text = getattr(right, 'text', b'')
                                if isinstance(right_text, bytes):
                                    right_text = right_text.decode()
                                if right_text in state.memory:
                                    self.constraint_propagator.record_assignment(var_name, source_var=right_text)
                            except Exception:
                                pass
                        logger.debug(f"Assigned {var_name} = {right_value}")
            
            return right_value
        
        # If statement (branch merging) - special handling needed
        if node_type == 'IfStatement':
            # Don't process here since walk() will visit children
            # Just note that we'd need special handling for branching
            pass
        
        return None
    
    def _execute_call(self, node: Any, state: ExecutionState, source: str) -> Optional[AbstractValue]:
        """Execute function call - track transformations."""
        callee_str = self._get_callee_string(node, source)
        callee_lower = callee_str.lower()
        
        # Get arguments using field-based access for tree-sitter
        arg_nodes = []
        if hasattr(node, 'child_by_field_name'):
            args_node = node.child_by_field_name('arguments')
            if args_node:
                arg_nodes = getattr(args_node, 'named_children', [])
        
        # Fallback to attribute access
        if not arg_nodes:
            arg_nodes = getattr(node, 'arguments', [])
        
        # Execute arguments
        arg_values = []
        for arg in arg_nodes:
            arg_val = self._execute_node(arg, state, source)
            if arg_val:
                arg_values.append(arg_val)
        
        # Check if this is a user source API call
        for api_pattern, origin in USER_SOURCE_APIS.items():
            if api_pattern in callee_lower:
                chain = OriginChain(origins=[origin])
                return AbstractValue(
                    value_type=AbstractValueType.RAW_INPUT,
                    origin=origin,
                    trust_level=TrustLevel.UNTRUSTED,
                    source_line=getattr(node, 'line', 0),
                    origin_chain=chain
                )
        
        # Check if it's a constructor (new URLSearchParams, etc.)
        if 'urlsearchparams' in callee_lower or 'url' in callee_lower:
            chain = OriginChain(origins=['URL'])
            return AbstractValue(
                value_type=AbstractValueType.RAW_INPUT,
                origin='URL',
                trust_level=TrustLevel.UNTRUSTED,
                source_line=getattr(node, 'line', 0),
                origin_chain=chain
            )
        
        # If we have arguments, apply transformation
        if arg_values:
            first_arg = arg_values[0]
            
            # Apply transformation to first argument
            transformed = first_arg.derive(callee_lower)
            return transformed
        
        # No arguments - check if it's a known getter
        if 'get' in callee_lower:
            return AbstractValue(
                value_type=AbstractValueType.UNKNOWN,
                origin="api_return",
                trust_level=TrustLevel.SEMI_TRUSTED,
                source_line=getattr(node, 'line', 0)
            )
        
        # Default: unknown function return
        return AbstractValue(
            value_type=AbstractValueType.UNKNOWN,
            origin="function_return",
            trust_level=TrustLevel.SEMI_TRUSTED,
            source_line=getattr(node, 'line', 0)
        )
    
    def _execute_new(self, node: Any, state: ExecutionState, source: str) -> Optional[AbstractValue]:
        """Execute new expression (constructor call)."""
        # Get constructor name
        constructor = None
        if hasattr(node, 'child_by_field_name'):
            # tree-sitter doesn't have a 'constructor' field for new_expression
            # The constructor is the first child
            children = getattr(node, 'named_children', [])
            if children:
                constructor = children[0]
        
        if not constructor:
            constructor = getattr(node, 'callee', None)
        
        constructor_name = ''
        if constructor:
            constructor_name = getattr(constructor, 'name', None) or getattr(constructor, 'text', '')
        
        constructor_lower = constructor_name.lower()
        
        # Get arguments
        arg_nodes = []
        if hasattr(node, 'child_by_field_name'):
            args_node = node.child_by_field_name('arguments')
            if args_node:
                arg_nodes = getattr(args_node, 'named_children', [])
        
        if not arg_nodes:
            arg_nodes = getattr(node, 'arguments', [])
        
        # Execute arguments
        arg_values = []
        for arg in arg_nodes:
            arg_val = self._execute_node(arg, state, source)
            if arg_val:
                arg_values.append(arg_val)
        
        # URLSearchParams constructor - if argument is tainted, result is tainted
        if 'urlsearchparams' in constructor_lower:
            if arg_values and arg_values[0].is_tainted():
                # Input is tainted (e.g., location.search), preserve it
                return arg_values[0].derive('URLSearchParams')
            # Even with no tainted input, URLSearchParams is user-controlled
            return AbstractValue(
                value_type=AbstractValueType.USER_CONTROLLED,
                origin='url',
                trust_level=TrustLevel.UNTRUSTED,
                source_line=getattr(node, 'line', 0)
            )
        
        # Other constructors - if first arg is tainted, propagate
        if arg_values and arg_values[0].is_tainted():
            return arg_values[0].derive(constructor_name)
        
        # Default: unknown object
        return AbstractValue(
            value_type=AbstractValueType.UNKNOWN,
            origin="object_creation",
            trust_level=TrustLevel.SEMI_TRUSTED,
            source_line=getattr(node, 'line', 0)
        )
    
    def _execute_if(self, node: Any, state: ExecutionState, source: str) -> None:
        """Execute if statement with branch merging."""
        # Execute condition (may have side effects)
        test = getattr(node, 'test', None)
        if test:
            self._execute_node(test, state, source)
        
        # Create separate states for then/else
        then_state = state.copy()
        else_state = state.copy()
        
        # Execute then branch
        consequent = getattr(node, 'consequent', None)
        if consequent:
            self._execute_node(consequent, then_state, source)
        
        # Execute else branch
        alternate = getattr(node, 'alternate', None)
        if alternate:
            self._execute_node(alternate, else_state, source)
        
        # Merge states back
        merged = then_state.merge_with(else_state)
        state.memory = merged.memory
    
    def _get_member_string(self, node: Any, source: str) -> str:
        """Get full member expression as string (e.g., 'location.search')."""
        parts = []
        current = node
        max_depth = 10  # Prevent infinite loops
        depth = 0
        
        while current and depth < max_depth:
            depth += 1
            current_type = getattr(current, 'type', None)
            
            if current_type == 'MemberExpression':
                # Get property using field-based access (tree-sitter)
                prop = None
                if hasattr(current, 'child_by_field_name'):
                    prop = current.child_by_field_name('property')
                if not prop:
                    prop = getattr(current, 'property', None)
                
                if prop:
                    prop_type = getattr(prop, 'type', None)
                    if prop_type == 'Identifier':
                        prop_name = getattr(prop, 'name', None) or getattr(prop, 'text', '')
                        if prop_name:
                            parts.insert(0, prop_name)
                
                # Get object using field-based access
                if hasattr(current, 'child_by_field_name'):
                    current = current.child_by_field_name('object')
                else:
                    current = getattr(current, 'object', None)
                    
            elif current_type == 'Identifier':
                current_name = getattr(current, 'name', None) or getattr(current, 'text', '')
                if current_name:
                    parts.insert(0, current_name)
                break
            elif current_type == 'CallExpression':
                # For chained calls like obj.method().property
                callee = None
                if hasattr(current, 'child_by_field_name'):
                    callee = current.child_by_field_name('function')
                if not callee:
                    callee = getattr(current, 'callee', None)
                current = callee
            else:
                break
        
        return '.'.join(parts) if parts else ''
    
    def _get_callee_string(self, node: Any, source: str) -> str:
        """Get function name from call expression."""
        # Try field-based access first (tree-sitter)
        callee = None
        if hasattr(node, 'child_by_field_name'):
            callee = node.child_by_field_name('function')
        if not callee:
            callee = getattr(node, 'callee', None)
        
        if not callee:
            return ""
        
        callee_type = getattr(callee, 'type', None)
        
        if callee_type == 'Identifier':
            return getattr(callee, 'name', None) or getattr(callee, 'text', '')
        
        if callee_type == 'MemberExpression':
            return self._get_member_string(callee, source)
        
        if callee_type == 'NewExpression':
            # Handle 'new URLSearchParams()' etc.
            constructor = None
            if hasattr(callee, 'child_by_field_name'):
                constructor = callee.child_by_field_name('constructor')
            if not constructor:
                constructor = getattr(callee, 'callee', None)
            
            if constructor:
                return getattr(constructor, 'name', None) or getattr(constructor, 'text', '')
        
        return ""


# =====================================================================
# Integration with existing taint engine
# =====================================================================

class SymbolicTaintIntegration:
    """
    Bridge between SymbolicExecutor and InverseTaintEngine.
    
    Strategy:
    1. Run symbolic execution to build abstract value map
    2. For each tainted abstract value, create TaintSource
    3. Feed into inverse taint engine for flow analysis
    """
    
    def __init__(self):
        self.executor = SymbolicExecutor()
    
    def analyze_with_symbolic_values(self, ast: Any, source_code: str) -> Dict[str, AbstractValue]:
        """
        Run symbolic execution and return tainted variables.
        
        Returns:
            Dict mapping variable names to their abstract values
        """
        state = self.executor.execute(ast, source_code)
        
        # Filter to only tainted values
        tainted_vars = {
            var: value
            for var, value in state.memory.items()
            if value.is_tainted()
        }
        
        if tainted_vars:
            logger.info(f"Symbolic execution found {len(tainted_vars)} tainted variables")
            for var, value in tainted_vars.items():
                logger.debug(
                    f"  {var}: {value.value_type.value} from {value.origin} "
                    f"(transforms: {value.transformations})"
                )
        
        return tainted_vars
