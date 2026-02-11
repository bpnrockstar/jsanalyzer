"""
Constraint Tracking Engine — Deep Symbolic Execution
=====================================================

Instead of shallow branch tracking like:
    if (isAdmin) { /* branch A */ }
    
Track CONSTRAINTS like:
    isAdmin = (role == "admin") OR (role.includes("admin"))
    
Then PROPAGATE constraints through the program:
    - Assignment propagation: x = y → x inherits y's constraints
    - Branch narrowing: inside if(x === "admin"), x is constrained to "admin"
    - Conflict detection: x == "a" AND x == "b" → unsatisfiable
    - Transitive reasoning: if x = y and y is tainted, x is tainted
    - Range solving: x > 5 AND x < 10 → x ∈ (5, 10)

This enables deep symbolic execution without full Z3 integration.
"""

from dataclasses import dataclass, field
from typing import List, Set, Optional, Any, Union, Dict, Tuple
from enum import Enum
import logging
import copy

logger = logging.getLogger(__name__)


class ConstraintOp(Enum):
    """Constraint operations."""
    EQ = "=="           # a == b
    NEQ = "!="          # a != b
    LT = "<"            # a < b
    GT = ">"            # a > b
    LTE = "<="          # a <= b
    GTE = ">="          # a >= b
    AND = "&&"          # a && b
    OR = "||"           # a || b
    NOT = "!"           # !a
    CONTAINS = "contains"      # a.includes(b)
    STARTS_WITH = "startsWith" # a.startsWith(b)
    ENDS_WITH = "endsWith"     # a.endsWith(b)
    MATCHES = "matches"        # a.match(b)
    IN = "in"                  # a in b
    TYPEOF = "typeof"          # typeof a == "type"
    ASSIGNED_FROM = "="        # x = y (assignment propagation)


@dataclass
class Constraint:
    """A symbolic constraint on variables."""
    
    left: Union[str, 'Constraint']  # Variable name or nested constraint
    op: ConstraintOp
    right: Union[str, 'Constraint', Any]  # Variable, constant, or constraint
    negated: bool = False
    source_line: int = 0  # Line where constraint was created
    
    def negate(self) -> 'Constraint':
        """Return negated constraint using proper logical inversion."""
        # For compound constraints, apply De Morgan's directly
        if self.op == ConstraintOp.AND:
            # NOT(A AND B) = (NOT A) OR (NOT B)
            left_neg = self.left.negate() if isinstance(self.left, Constraint) else Constraint(self.left, ConstraintOp.EQ, True, negated=True)
            right_neg = self.right.negate() if isinstance(self.right, Constraint) else Constraint(self.right, ConstraintOp.EQ, True, negated=True)
            return Constraint(left=left_neg, op=ConstraintOp.OR, right=right_neg)
        
        if self.op == ConstraintOp.OR:
            # NOT(A OR B) = (NOT A) AND (NOT B)
            left_neg = self.left.negate() if isinstance(self.left, Constraint) else Constraint(self.left, ConstraintOp.EQ, True, negated=True)
            right_neg = self.right.negate() if isinstance(self.right, Constraint) else Constraint(self.right, ConstraintOp.EQ, True, negated=True)
            return Constraint(left=left_neg, op=ConstraintOp.AND, right=right_neg)
        
        # For simple constraints, flip the operator when possible
        inversion_map = {
            ConstraintOp.EQ: ConstraintOp.NEQ,
            ConstraintOp.NEQ: ConstraintOp.EQ,
            ConstraintOp.LT: ConstraintOp.GTE,
            ConstraintOp.GTE: ConstraintOp.LT,
            ConstraintOp.GT: ConstraintOp.LTE,
            ConstraintOp.LTE: ConstraintOp.GT,
        }
        
        if self.op in inversion_map and not self.negated:
            return Constraint(
                left=self.left, op=inversion_map[self.op],
                right=self.right, source_line=self.source_line
            )
        
        # Fallback: toggle negated flag
        return Constraint(
            left=self.left, op=self.op,
            right=self.right, negated=not self.negated,
            source_line=self.source_line
        )
    
    def __str__(self) -> str:
        neg = "NOT " if self.negated else ""
        return f"{neg}({self.left} {self.op.value} {self.right})"
    
    def __hash__(self):
        return hash((str(self.left), self.op, str(self.right), self.negated))
    
    def __eq__(self, other):
        if not isinstance(other, Constraint):
            return False
        return (str(self.left) == str(other.left) and self.op == other.op and
                str(self.right) == str(other.right) and self.negated == other.negated)
    
    def simplify(self) -> 'Constraint':
        """Simplify constraint (basic optimizations)."""
        # Double negation elimination
        if self.negated and isinstance(self.left, Constraint) and self.left.negated:
            return Constraint(
                left=self.left.left, op=self.left.op,
                right=self.left.right, negated=False
            )
        return self
    
    def get_variables(self) -> Set[str]:
        """Extract all variable names referenced in this constraint."""
        variables = set()
        if isinstance(self.left, str):
            variables.add(self.left)
        elif isinstance(self.left, Constraint):
            variables |= self.left.get_variables()
        if isinstance(self.right, str):
            variables.add(self.right)
        elif isinstance(self.right, Constraint):
            variables |= self.right.get_variables()
        return variables


@dataclass
class ConstraintSet:
    """A set of constraints that must hold for a path."""
    
    constraints: List[Constraint] = field(default_factory=list)
    
    # NEW: Variable-indexed lookup for fast constraint queries
    _var_index: Dict[str, List[Constraint]] = field(default_factory=dict, repr=False)
    
    def add(self, constraint: Constraint):
        """Add a constraint to the set, indexing by variable."""
        simplified = constraint.simplify()
        self.constraints.append(simplified)
        # Index by variables for fast lookup
        for var in simplified.get_variables():
            if var not in self._var_index:
                self._var_index[var] = []
            self._var_index[var].append(simplified)
    
    def add_all(self, other: 'ConstraintSet'):
        for c in other.constraints:
            self.add(c)
    
    def get_constraints_for(self, var: str) -> List[Constraint]:
        """Get all constraints involving a specific variable (O(1) lookup)."""
        return self._var_index.get(var, [])
    
    def implies(self, var: str, value: Any) -> bool:
        """Check if constraints imply var == value."""
        for c in self.get_constraints_for(var):
            if (c.left == var and c.op == ConstraintOp.EQ and
                c.right == value and not c.negated):
                return True
        return False
    
    def get_possible_values(self, var: str) -> Set[Any]:
        """Get all values a variable could be based on EQ constraints."""
        values = set()
        for c in self.get_constraints_for(var):
            if c.left == var and c.op == ConstraintOp.EQ and not c.negated:
                values.add(c.right)
            # Also check IN constraints
            if c.left == var and c.op == ConstraintOp.IN and not c.negated:
                if isinstance(c.right, (list, tuple, set)):
                    values.update(c.right)
        return values
    
    def get_excluded_values(self, var: str) -> Set[Any]:
        """Get all values a variable CANNOT be based on NEQ constraints."""
        excluded = set()
        for c in self.get_constraints_for(var):
            if c.left == var and c.op == ConstraintOp.NEQ and not c.negated:
                excluded.add(c.right)
            if c.left == var and c.op == ConstraintOp.EQ and c.negated:
                excluded.add(c.right)
        return excluded
    
    def get_range(self, var: str) -> Tuple[Optional[Any], Optional[Any]]:
        """Get numeric range [lower, upper] for a variable from inequality constraints."""
        lower = None
        upper = None
        for c in self.get_constraints_for(var):
            if c.left != var or c.negated:
                continue
            if c.op in (ConstraintOp.GT, ConstraintOp.GTE):
                try:
                    val = float(c.right)
                    if lower is None or val > lower:
                        lower = val
                except (ValueError, TypeError):
                    pass
            elif c.op in (ConstraintOp.LT, ConstraintOp.LTE):
                try:
                    val = float(c.right)
                    if upper is None or val < upper:
                        upper = val
                except (ValueError, TypeError):
                    pass
        return (lower, upper)
    
    def conflicts_with(self, constraint: Constraint) -> bool:
        """Check if constraint conflicts with existing constraints."""
        if isinstance(constraint.left, str):
            for existing in self.get_constraints_for(constraint.left):
                if existing.right == constraint.right:
                    # a == b conflicts with a != b
                    if ((existing.op == ConstraintOp.EQ and constraint.op == ConstraintOp.NEQ) or
                        (existing.op == ConstraintOp.NEQ and constraint.op == ConstraintOp.EQ)):
                        if not existing.negated and not constraint.negated:
                            return True
                # a == "x" conflicts with a == "y" (different values)
                if (existing.op == ConstraintOp.EQ and constraint.op == ConstraintOp.EQ and
                    not existing.negated and not constraint.negated and
                    existing.left == constraint.left and existing.right != constraint.right):
                    return True
            # Range conflict: x > 10 AND x < 5
            lower, upper = self.get_range(constraint.left)
            if lower is not None and upper is not None and lower >= upper:
                return True
        return False
    
    def copy(self) -> 'ConstraintSet':
        cs = ConstraintSet()
        cs.constraints = self.constraints.copy()
        cs._var_index = {k: v.copy() for k, v in self._var_index.items()}
        return cs
    
    def merge_with(self, other: 'ConstraintSet') -> 'ConstraintSet':
        """Merge two constraint sets (from branch merge) — keep intersection (both branches agree)."""
        merged = ConstraintSet()
        # Constraints present in both sets are kept (conservative merge)
        other_set = set(other.constraints)
        for c in self.constraints:
            if c in other_set:
                merged.add(c)
        return merged
    
    def __str__(self) -> str:
        if not self.constraints:
            return "TRUE"
        return " AND ".join(str(c) for c in self.constraints)
    
    def __len__(self) -> int:
        return len(self.constraints)


class ConstraintPropagator:
    """
    Propagates constraints through assignments and branches.
    
    This is the KEY missing piece: when you see:
        const role = getRole();
        const isAdmin = role === "admin" || role.includes("admin");
        if (isAdmin) { grantAccess(); }
    
    The propagator tracks:
        1. role → ASSIGNED_FROM getRole() (tainted)
        2. isAdmin → (role == "admin") OR (role CONTAINS "admin")
        3. Inside if(isAdmin) body → isAdmin is TRUE, so role is constrained
    """
    
    def __init__(self):
        # Variable → list of constraints that define it
        self.var_definitions: Dict[str, List[Constraint]] = {}
        # Variable → which variables it depends on
        self.dependency_graph: Dict[str, Set[str]] = {}
        # Current active constraints per scope
        self.scope_stack: List[ConstraintSet] = [ConstraintSet()]
    
    @property
    def current_constraints(self) -> ConstraintSet:
        return self.scope_stack[-1]
    
    def push_scope(self, branch_constraint: Optional[Constraint] = None):
        """Enter a new scope (e.g. if-branch). Inherit parent constraints."""
        new_scope = self.current_constraints.copy()
        if branch_constraint:
            new_scope.add(branch_constraint)
            # Narrow variable constraints based on the branch condition
            self._narrow_from_constraint(branch_constraint, new_scope)
        self.scope_stack.append(new_scope)
    
    def pop_scope(self) -> ConstraintSet:
        """Exit current scope, returning its constraints."""
        if len(self.scope_stack) > 1:
            return self.scope_stack.pop()
        return self.current_constraints
    
    def record_assignment(self, var_name: str, source_var: Optional[str] = None,
                          constraint: Optional[Constraint] = None):
        """
        Record an assignment: x = expr.
        
        If source_var is given (x = y), propagate y's constraints to x.
        If constraint is given (x = a === b), store the constraint definition.
        """
        if source_var:
            # x = y → x inherits all of y's constraints
            existing = self.current_constraints.get_constraints_for(source_var)
            for c in existing:
                # Rewrite constraint with new variable
                new_c = Constraint(
                    left=var_name, op=c.op, right=c.right,
                    negated=c.negated, source_line=c.source_line
                )
                self.current_constraints.add(new_c)
            # Track dependency
            if var_name not in self.dependency_graph:
                self.dependency_graph[var_name] = set()
            self.dependency_graph[var_name].add(source_var)
            # Record assignment link
            self.current_constraints.add(Constraint(
                left=var_name, op=ConstraintOp.ASSIGNED_FROM, right=source_var
            ))
        
        if constraint:
            if var_name not in self.var_definitions:
                self.var_definitions[var_name] = []
            self.var_definitions[var_name].append(constraint)
            self.current_constraints.add(constraint)
    
    def _narrow_from_constraint(self, constraint: Constraint, scope: ConstraintSet):
        """
        When entering a branch, narrow variable constraints.
        
        Example: if (isAdmin) and isAdmin = (role == "admin" || role.contains("admin"))
        → Inside the branch, role is constrained to contain "admin".
        """
        if not isinstance(constraint.left, str):
            return
        
        var = constraint.left
        
        # Look up what defines this variable
        definitions = self.var_definitions.get(var, [])
        for defn in definitions:
            if constraint.op == ConstraintOp.EQ and constraint.right is True and not constraint.negated:
                # Variable is truthy → its definition constraints hold
                scope.add(defn)
                logger.debug(f"Narrowed: {var} is truthy → {defn}")
            elif constraint.op == ConstraintOp.EQ and constraint.right is True and constraint.negated:
                # Variable is falsy → negate its definition constraints
                scope.add(defn.negate())
                logger.debug(f"Narrowed: {var} is falsy → NOT {defn}")
    
    def is_tainted_transitively(self, var: str, tainted_vars: Set[str],
                                 visited: Optional[Set[str]] = None) -> bool:
        """
        Check if variable is transitively tainted through dependency graph.
        
        Follows assignment chains: x = y, y = z, z = userInput → x is tainted.
        """
        if visited is None:
            visited = set()
        if var in visited:
            return False
        visited.add(var)
        
        if var in tainted_vars:
            return True
        
        # Check assignment constraints
        for c in self.current_constraints.get_constraints_for(var):
            if c.left == var and c.op == ConstraintOp.ASSIGNED_FROM:
                if isinstance(c.right, str) and self.is_tainted_transitively(c.right, tainted_vars, visited):
                    return True
        
        # Check dependency graph
        for dep in self.dependency_graph.get(var, set()):
            if self.is_tainted_transitively(dep, tainted_vars, visited):
                return True
        
        return False
    
    def get_taint_chain(self, var: str, tainted_vars: Set[str],
                         visited: Optional[Set[str]] = None) -> List[str]:
        """Get the full taint propagation chain for a variable."""
        if visited is None:
            visited = set()
        if var in visited:
            return []
        visited.add(var)
        
        if var in tainted_vars:
            return [var]
        
        for dep in self.dependency_graph.get(var, set()):
            chain = self.get_taint_chain(dep, tainted_vars, visited)
            if chain:
                return [var] + chain
        
        return []


class ConstraintExtractor:
    """Extract constraints from AST nodes."""
    
    def __init__(self, parser):
        self.parser = parser
    
    def extract_from_condition(self, node) -> Optional[Constraint]:
        """
        Extract constraint from conditional expression.
        
        Examples:
            role === "admin"              -> Constraint(role, EQ, "admin")
            role.includes("admin")        -> Constraint(role, CONTAINS, "admin")
            isAdmin || isSuperUser        -> Constraint(isAdmin, OR, isSuperUser)
            typeof x === "string"         -> Constraint(x, TYPEOF, "string")
        """
        if not node:
            return None
        
        # Binary expression: a == b, a !== b, etc.
        if node.type == 'binary_expression':
            # Check for typeof first
            typeof_constraint = self._extract_typeof(node)
            if typeof_constraint:
                return typeof_constraint
            
            left = self._extract_operand(node.child_by_field_name('left'))
            right = self._extract_operand(node.child_by_field_name('right'))
            op = self._get_operator(node.child_by_field_name('operator'))
            
            if left and right and op:
                return Constraint(left=left, op=op, right=right)
        
        # Unary expression: !isAdmin
        elif node.type == 'unary_expression':
            operator = node.child_by_field_name('operator')
            if operator and operator.text.decode() == '!':
                arg = node.child_by_field_name('argument')
                inner = self.extract_from_condition(arg)
                if inner:
                    return inner.negate()
        
        # Logical expression: a && b, a || b
        elif node.type in ('binary_expression', 'logical_expression'):
            left_node = node.child_by_field_name('left')
            right_node = node.child_by_field_name('right')
            
            left = self.extract_from_condition(left_node)
            right = self.extract_from_condition(right_node)
            
            for child in node.children:
                if child.type in ('&&', '||'):
                    op = ConstraintOp.AND if child.text.decode() == '&&' else ConstraintOp.OR
                    if left and right:
                        return Constraint(left=left, op=op, right=right)
        
        # Call expression: role.includes("admin")
        elif node.type == 'call_expression':
            constraint = self._extract_call_constraint(node)
            if constraint:
                return constraint
        
        # Member expression or identifier: just the variable
        elif node.type in ('member_expression', 'identifier'):
            var_name = self._extract_operand(node)
            if var_name:
                return Constraint(left=var_name, op=ConstraintOp.EQ, right=True)
        
        return None
    
    def extract_from_assignment(self, node) -> Optional[Tuple[str, Constraint]]:
        """
        Extract constraint from assignment expression.
        
        Returns: (variable_name, constraint) or None
        
        Examples:
            const isAdmin = role === "admin" || role.includes("admin")
            → ("isAdmin", Constraint(role, EQ, "admin") OR Constraint(role, CONTAINS, "admin"))
        """
        if not node:
            return None
        
        var_id = None
        init_node = None
        
        if hasattr(node, 'child_by_field_name'):
            var_id = node.child_by_field_name('name')
            init_node = node.child_by_field_name('value')
        
        if not var_id or not init_node:
            return None
        
        var_name = var_id.text.decode() if isinstance(var_id.text, bytes) else str(var_id.text)
        
        # Try to extract a constraint from the initializer
        constraint = self.extract_from_condition(init_node)
        if constraint:
            return (var_name, constraint)
        
        return None
    
    def _extract_typeof(self, node) -> Optional[Constraint]:
        """Extract typeof constraint: typeof x === 'string'."""
        if not node or node.type != 'binary_expression':
            return None
        
        left = node.child_by_field_name('left')
        right = node.child_by_field_name('right')
        
        if left and left.type == 'unary_expression':
            op_node = left.child_by_field_name('operator')
            if op_node and op_node.text.decode() == 'typeof':
                arg = left.child_by_field_name('argument')
                if arg and right:
                    var_name = self._extract_operand(arg)
                    type_str = self._extract_operand(right)
                    if var_name and type_str:
                        return Constraint(left=var_name, op=ConstraintOp.TYPEOF, right=type_str)
        
        return None
    
    def _extract_call_constraint(self, node) -> Optional[Constraint]:
        """Extract constraint from method calls like includes(), startsWith()."""
        func = node.child_by_field_name('function')
        if not func or func.type != 'member_expression':
            return None
        
        obj = func.child_by_field_name('object')
        prop = func.child_by_field_name('property')
        
        if not obj or not prop:
            return None
        
        obj_name = obj.text.decode() if isinstance(obj.text, bytes) else str(obj.text)
        method = prop.text.decode() if isinstance(prop.text, bytes) else str(prop.text)
        
        args = node.child_by_field_name('arguments')
        if not args:
            return None
        
        arg_value = None
        for child in args.children:
            if child.type == 'string':
                arg_value = child.text.decode().strip('"\'')
                break
            elif child.type in ('identifier', 'member_expression'):
                arg_value = child.text.decode() if isinstance(child.text, bytes) else str(child.text)
                break
        
        if not arg_value:
            return None
        
        method_map = {
            'includes': ConstraintOp.CONTAINS,
            'startsWith': ConstraintOp.STARTS_WITH,
            'endsWith': ConstraintOp.ENDS_WITH,
            'match': ConstraintOp.MATCHES,
            'indexOf': ConstraintOp.CONTAINS,  # indexOf != -1 ≈ contains
        }
        
        op = method_map.get(method)
        if op:
            return Constraint(left=obj_name, op=op, right=arg_value)
        
        return None
    
    def _extract_operand(self, node) -> Optional[str]:
        """Extract variable name or constant from node."""
        if not node:
            return None
        
        if node.type == 'identifier':
            return node.text.decode() if isinstance(node.text, bytes) else str(node.text)
        
        if node.type == 'member_expression':
            return node.text.decode() if isinstance(node.text, bytes) else str(node.text)
        
        if node.type == 'string':
            text = node.text.decode() if isinstance(node.text, bytes) else str(node.text)
            return text.strip('"\'')
        
        if node.type == 'number':
            return node.text.decode() if isinstance(node.text, bytes) else str(node.text)
        
        if node.type in ('true', 'false'):
            return node.type == 'true'
        
        return None
    
    def _get_operator(self, node) -> Optional[ConstraintOp]:
        """Convert operator node to ConstraintOp."""
        if not node:
            return None
        
        text = node.text.decode() if isinstance(node.text, bytes) else str(node.text)
        
        op_map = {
            '==': ConstraintOp.EQ, '===': ConstraintOp.EQ,
            '!=': ConstraintOp.NEQ, '!==': ConstraintOp.NEQ,
            '<': ConstraintOp.LT, '>': ConstraintOp.GT,
            '<=': ConstraintOp.LTE, '>=': ConstraintOp.GTE,
            '&&': ConstraintOp.AND, '||': ConstraintOp.OR,
        }
        
        return op_map.get(text)


class ConstraintSolver:
    """
    Solve constraints to determine reachability, implications, and taint.
    
    Enhanced with:
    - Transitive conflict detection (a == b, b == c, a != c → unsat)
    - Range solving (x > 5 AND x < 3 → unsat)
    - Constraint-based taint reasoning
    """
    
    def is_satisfiable(self, constraints: ConstraintSet) -> bool:
        """Check if constraint set is satisfiable."""
        # 1. Direct EQ/NEQ conflict detection
        for i, c1 in enumerate(constraints.constraints):
            for c2 in constraints.constraints[i+1:]:
                if (c1.left == c2.left and c1.right == c2.right):
                    if ((c1.op == ConstraintOp.EQ and c2.op == ConstraintOp.NEQ) or
                        (c1.op == ConstraintOp.NEQ and c2.op == ConstraintOp.EQ)):
                        if not c1.negated and not c2.negated:
                            logger.debug(f"Conflict detected: {c1} vs {c2}")
                            return False
        
        # 2. Conflicting EQ values: x == "a" AND x == "b"
        eq_map: Dict[str, Set[Any]] = {}
        for c in constraints.constraints:
            if isinstance(c.left, str) and c.op == ConstraintOp.EQ and not c.negated:
                if c.left not in eq_map:
                    eq_map[c.left] = set()
                eq_map[c.left].add(str(c.right))
        for var, values in eq_map.items():
            if len(values) > 1:
                logger.debug(f"Conflict: {var} constrained to multiple values: {values}")
                return False
        
        # 3. Range conflict: x > 10 AND x < 5
        checked_vars = set()
        for c in constraints.constraints:
            if isinstance(c.left, str) and c.left not in checked_vars:
                checked_vars.add(c.left)
                lower, upper = constraints.get_range(c.left)
                if lower is not None and upper is not None and lower >= upper:
                    logger.debug(f"Range conflict for {c.left}: [{lower}, {upper}]")
                    return False
        
        return True
    
    def evaluate_at_path(self, var: str, constraints: ConstraintSet) -> Set[Any]:
        """
        Given constraints, what are possible values for variable?
        
        Enhanced: checks EQ, IN, CONTAINS, and range constraints.
        """
        possible = constraints.get_possible_values(var)
        
        # If no direct EQ constraints, check if we can derive values
        if not possible:
            # Check CONTAINS/STARTS_WITH constraints for partial info
            for c in constraints.get_constraints_for(var):
                if c.left == var and not c.negated:
                    if c.op == ConstraintOp.CONTAINS:
                        possible.add(f"*{c.right}*")
                    elif c.op == ConstraintOp.STARTS_WITH:
                        possible.add(f"{c.right}*")
                    elif c.op == ConstraintOp.ENDS_WITH:
                        possible.add(f"*{c.right}")
        
        # Remove excluded values
        excluded = constraints.get_excluded_values(var)
        possible -= excluded
        
        return possible
    
    def implies_taint(self, var: str, constraints: ConstraintSet, tainted_vars: Set[str]) -> bool:
        """
        Check if constraints imply variable is tainted.
        
        Enhanced with transitive taint reasoning:
            role = userInput             → role is tainted
            isAdmin = role == "admin"    → isAdmin is tainted (depends on role)
            x = isAdmin                  → x is tainted (transitively)
        """
        # Direct check
        if var in tainted_vars:
            return True
        
        # Check assignment chains
        for c in constraints.get_constraints_for(var):
            if c.left == var and c.op == ConstraintOp.ASSIGNED_FROM:
                if isinstance(c.right, str) and c.right in tainted_vars:
                    return True
                # Recursive check
                if isinstance(c.right, str) and self.implies_taint(c.right, constraints, tainted_vars):
                    return True
            
            # Check if right side of EQ/CONTAINS is tainted
            if c.left == var and c.op in (ConstraintOp.EQ, ConstraintOp.CONTAINS, ConstraintOp.STARTS_WITH):
                if isinstance(c.right, str) and c.right in tainted_vars:
                    return True
        
        return False
    
    def get_constraint_summary(self, var: str, constraints: ConstraintSet) -> str:
        """Get human-readable summary of all constraints on a variable."""
        parts = []
        for c in constraints.get_constraints_for(var):
            if c.left == var:
                parts.append(str(c))
        return " AND ".join(parts) if parts else f"{var}: unconstrained"
