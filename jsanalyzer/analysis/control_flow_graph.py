"""
Control Flow Graph (CFG) Module for Phase 2

Builds a CFG with basic blocks to enable branch-aware taint analysis.
This allows the taint engine to understand:
- Which code paths are reachable
- How taint merges at branch join points
- When sanitization is conditional (inside if-block, sink outside)

Author: JSAnalyzer Phase 2
"""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class BlockType(Enum):
    """Type of basic block."""
    ENTRY = "entry"
    EXIT = "exit"
    NORMAL = "normal"
    BRANCH = "branch"  # if/switch condition
    LOOP_HEADER = "loop_header"
    LOOP_BODY = "loop_body"
    TRY = "try"
    CATCH = "catch"
    FINALLY = "finally"


@dataclass
class BasicBlock:
    """
    A basic block: sequence of statements with no branching.
    
    Control flow enters at the top and exits at the bottom.
    No jumps in the middle.
    """
    id: str
    block_type: BlockType = BlockType.NORMAL
    statements: List[Any] = field(default_factory=list)  # ASTNode list
    predecessors: List[str] = field(default_factory=list)  # Block IDs
    successors: List[str] = field(default_factory=list)    # Block IDs
    
    # Variable tracking
    defined_vars: Set[str] = field(default_factory=set)
    used_vars: Set[str] = field(default_factory=set)
    
    # Taint state (populated during taint analysis)
    taint_in: Dict[str, Any] = field(default_factory=dict)   # var -> TaintSource
    taint_out: Dict[str, Any] = field(default_factory=dict)  # var -> TaintSource
    
    # Metadata
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    
    def add_statement(self, stmt: Any) -> None:
        """Add a statement to this block."""
        self.statements.append(stmt)
        if hasattr(stmt, 'line'):
            if self.start_line is None:
                self.start_line = stmt.line
            self.end_line = stmt.line
    
    def add_predecessor(self, block_id: str) -> None:
        """Add a predecessor block."""
        if block_id not in self.predecessors:
            self.predecessors.append(block_id)
    
    def add_successor(self, block_id: str) -> None:
        """Add a successor block."""
        if block_id not in self.successors:
            self.successors.append(block_id)
    
    def __repr__(self) -> str:
        return (
            f"BasicBlock(id={self.id}, type={self.block_type.value}, "
            f"stmts={len(self.statements)}, preds={self.predecessors}, "
            f"succs={self.successors})"
        )


@dataclass
class PhiNode:
    """
    Phi node: merge point for variables from multiple branches.
    
    At join points (where if/else merge, loop back-edges, etc.),
    we need to merge taint states from all incoming paths.
    """
    variable: str
    block_id: str  # Block where this phi node lives
    incoming_values: Dict[str, Any] = field(default_factory=dict)  # pred_block_id -> taint
    merged_taint: Optional[Any] = None
    confidence_multiplier: float = 1.0
    
    def merge(self) -> Any:
        """
        Merge taint from all incoming branches.
        
        Rules:
        - If ALL paths taint → confidence ×1.0
        - If SOME paths taint → confidence ×0.7 (partial taint)
        - If NO paths taint → None
        """
        if not self.incoming_values:
            self.merged_taint = None
            self.confidence_multiplier = 1.0
            return None
        
        # Filter out None values
        tainted_values = {k: v for k, v in self.incoming_values.items() if v is not None}
        
        if not tainted_values:
            # No paths taint
            self.merged_taint = None
            self.confidence_multiplier = 1.0
            return None
        
        if len(tainted_values) == len(self.incoming_values):
            # ALL paths taint → full confidence
            self.confidence_multiplier = 1.0
        else:
            # SOME paths taint → reduced confidence
            ratio = len(tainted_values) / len(self.incoming_values)
            self.confidence_multiplier = 0.5 + (ratio * 0.5)  # 0.5-1.0 range
        
        # Use the first tainted value as representative
        # (In practice, we'd want to merge metadata from all sources)
        self.merged_taint = next(iter(tainted_values.values()))
        
        return self.merged_taint
    
    def __repr__(self) -> str:
        return (
            f"PhiNode(var={self.variable}, block={self.block_id}, "
            f"incoming={len(self.incoming_values)}, conf={self.confidence_multiplier:.2f})"
        )


class ControlFlowGraph:
    """
    Control Flow Graph builder and analyzer.
    
    Builds a CFG for a function, enabling branch-aware taint analysis.
    """
    
    def __init__(self, ast_parser):
        """
        Initialize CFG builder.
        
        Args:
            ast_parser: ASTParser instance for walking the AST
        """
        self.parser = ast_parser
        self.blocks: Dict[str, BasicBlock] = {}
        self.entry_block: Optional[str] = None
        self.exit_blocks: Set[str] = set()
        self.phi_nodes: Dict[str, List[PhiNode]] = {}  # block_id -> phi nodes
        
        self.function_name: str = ""
        self._block_counter: int = 0
        self._current_block: Optional[BasicBlock] = None
    
    def _new_block_id(self, prefix: str = "block") -> str:
        """Generate a unique block ID."""
        self._block_counter += 1
        return f"{self.function_name}_{prefix}_{self._block_counter}"
    
    def _create_block(self, block_type: BlockType = BlockType.NORMAL) -> BasicBlock:
        """Create a new basic block."""
        block_id = self._new_block_id(block_type.value)
        block = BasicBlock(id=block_id, block_type=block_type)
        self.blocks[block_id] = block
        return block
    
    def build_cfg(self, func_node: Any, function_name: str) -> None:
        """
        Build CFG for a function.
        
        Args:
            func_node: AST node for the function
            function_name: Name of the function
        """
        self.function_name = function_name
        self._block_counter = 0
        self.blocks = {}
        self.phi_nodes = {}
        
        # Create entry block
        entry = self._create_block(BlockType.ENTRY)
        self.entry_block = entry.id
        self._current_block = entry
        
        # Get function body
        body = func_node.get('body')
        if not body:
            logger.warning(f"Function {function_name} has no body")
            return
        
        # Process function body
        if body.type == 'BlockStatement':
            statements = body.get('body', [])
            self._process_statements(statements)
        else:
            # Arrow function with expression body
            self._current_block.add_statement(body)
        
        # Mark current block as exit if it doesn't have successors
        if self._current_block and not self._current_block.successors:
            self.exit_blocks.add(self._current_block.id)
        
        logger.debug(
            f"Built CFG for {function_name}: {len(self.blocks)} blocks, "
            f"{len(self.phi_nodes)} phi nodes"
        )
    
    def _process_statements(self, statements: List[Any]) -> None:
        """Process a list of statements, creating blocks as needed."""
        for stmt in statements:
            if not stmt:
                continue
            
            stmt_type = stmt.type
            
            # Branch statements → create new blocks
            if stmt_type == 'IfStatement':
                self._process_if_statement(stmt)
            elif stmt_type == 'SwitchStatement':
                self._process_switch_statement(stmt)
            elif stmt_type == 'ForStatement' or stmt_type == 'WhileStatement':
                self._process_loop_statement(stmt)
            elif stmt_type == 'ForOfStatement' or stmt_type == 'ForInStatement':
                self._process_for_of_statement(stmt)
            elif stmt_type == 'TryStatement':
                self._process_try_statement(stmt)
            elif stmt_type == 'ReturnStatement' or stmt_type == 'ThrowStatement':
                self._current_block.add_statement(stmt)
                # Return/throw ends the block
                self.exit_blocks.add(self._current_block.id)
                # Start new block for any following statements (unreachable, but handle gracefully)
                self._current_block = self._create_block()
            else:
                # Normal statement → add to current block
                self._current_block.add_statement(stmt)
    
    def _process_if_statement(self, stmt: Any) -> None:
        """
        Process if-statement: creates branch and join blocks.
        
        Structure:
            current_block → [then_block, else_block] → join_block
        """
        # Add condition to current block
        condition = stmt.get('test')
        if condition:
            self._current_block.add_statement(condition)
        
        # Create branch block
        branch_block = self._current_block
        branch_block.block_type = BlockType.BRANCH
        
        # Create then block
        then_block = self._create_block()
        branch_block.add_successor(then_block.id)
        then_block.add_predecessor(branch_block.id)
        
        # Process then branch
        consequent = stmt.get('consequent')
        if consequent:
            self._current_block = then_block
            if consequent.type == 'BlockStatement':
                self._process_statements(consequent.get('body', []))
            else:
                self._current_block.add_statement(consequent)
        
        then_exit = self._current_block
        
        # Create else block (if exists)
        else_exit = None
        alternate = stmt.get('alternate')
        if alternate:
            else_block = self._create_block()
            branch_block.add_successor(else_block.id)
            else_block.add_predecessor(branch_block.id)
            
            self._current_block = else_block
            if alternate.type == 'BlockStatement':
                self._process_statements(alternate.get('body', []))
            else:
                # Could be another if-statement (else if)
                if alternate.type == 'IfStatement':
                    self._process_if_statement(alternate)
                else:
                    self._current_block.add_statement(alternate)
            
            else_exit = self._current_block
        
        # Create join block
        join_block = self._create_block()
        
        # Connect then branch to join
        if then_exit and then_exit.id not in self.exit_blocks:
            then_exit.add_successor(join_block.id)
            join_block.add_predecessor(then_exit.id)
        
        # Connect else branch to join (or branch directly if no else)
        if else_exit:
            if else_exit.id not in self.exit_blocks:
                else_exit.add_successor(join_block.id)
                join_block.add_predecessor(else_exit.id)
        else:
            # No else → branch falls through to join
            branch_block.add_successor(join_block.id)
            join_block.add_predecessor(branch_block.id)
        
        # Continue with join block
        self._current_block = join_block
        
        # Create phi nodes for variables defined in branches
        self._create_phi_nodes_for_join(join_block, [then_block, else_block] if else_block else [then_block])
    
    def _process_switch_statement(self, stmt: Any) -> None:
        """Process switch statement."""
        # Simplified: treat like multiple if-else
        # TODO: Full switch case handling
        discriminant = stmt.get('discriminant')
        if discriminant:
            self._current_block.add_statement(discriminant)
        
        branch_block = self._current_block
        branch_block.block_type = BlockType.BRANCH
        
        cases = stmt.get('cases', [])
        case_blocks = []
        
        for case in cases:
            case_block = self._create_block()
            branch_block.add_successor(case_block.id)
            case_block.add_predecessor(branch_block.id)
            
            self._current_block = case_block
            consequent = case.get('consequent', [])
            self._process_statements(consequent)
            
            case_blocks.append(self._current_block)
        
        # Join block
        join_block = self._create_block()
        for case_exit in case_blocks:
            if case_exit.id not in self.exit_blocks:
                case_exit.add_successor(join_block.id)
                join_block.add_predecessor(case_exit.id)
        
        self._current_block = join_block
    
    def _process_loop_statement(self, stmt: Any) -> None:
        """
        Process for/while loop.
        
        Structure:
            current_block → loop_header → [loop_body (back-edge to header), exit_block]
        """
        # Loop header (condition check)
        loop_header = self._create_block(BlockType.LOOP_HEADER)
        self._current_block.add_successor(loop_header.id)
        loop_header.add_predecessor(self._current_block.id)
        
        # Add loop condition to header
        test = stmt.get('test')
        if test:
            loop_header.add_statement(test)
        
        # Loop body
        loop_body = self._create_block(BlockType.LOOP_BODY)
        loop_header.add_successor(loop_body.id)
        loop_body.add_predecessor(loop_header.id)
        
        self._current_block = loop_body
        body = stmt.get('body')
        if body:
            if body.type == 'BlockStatement':
                self._process_statements(body.get('body', []))
            else:
                self._current_block.add_statement(body)
        
        # Back-edge from body to header
        self._current_block.add_successor(loop_header.id)
        loop_header.add_predecessor(self._current_block.id)
        
        # Exit block (when loop condition is false)
        exit_block = self._create_block()
        loop_header.add_successor(exit_block.id)
        exit_block.add_predecessor(loop_header.id)
        
        self._current_block = exit_block
    
    def _process_for_of_statement(self, stmt: Any) -> None:
        """Process for-of/for-in loop."""
        # Similar to regular loop, but track loop variable
        self._process_loop_statement(stmt)
    
    def _process_try_statement(self, stmt: Any) -> None:
        """
        Process try-catch-finally.
        
        Structure:
            current_block → [try_block, catch_block] → finally_block → join_block
        """
        branch_block = self._current_block
        
        # Try block
        try_block = self._create_block(BlockType.TRY)
        branch_block.add_successor(try_block.id)
        try_block.add_predecessor(branch_block.id)
        
        self._current_block = try_block
        block = stmt.get('block')
        if block:
            self._process_statements(block.get('body', []))
        try_exit = self._current_block
        
        # Catch block
        catch_exit = None
        handler = stmt.get('handler')
        if handler:
            catch_block = self._create_block(BlockType.CATCH)
            branch_block.add_successor(catch_block.id)
            catch_block.add_predecessor(branch_block.id)
            
            self._current_block = catch_block
            catch_body = handler.get('body')
            if catch_body:
                self._process_statements(catch_body.get('body', []))
            catch_exit = self._current_block
        
        # Finally block
        finally_exit = None
        finalizer = stmt.get('finalizer')
        if finalizer:
            finally_block = self._create_block(BlockType.FINALLY)
            
            # Both try and catch lead to finally
            if try_exit.id not in self.exit_blocks:
                try_exit.add_successor(finally_block.id)
                finally_block.add_predecessor(try_exit.id)
            if catch_exit and catch_exit.id not in self.exit_blocks:
                catch_exit.add_successor(finally_block.id)
                finally_block.add_predecessor(catch_exit.id)
            
            self._current_block = finally_block
            self._process_statements(finalizer.get('body', []))
            finally_exit = self._current_block
        
        # Join block
        join_block = self._create_block()
        
        # Connect all exits to join
        for exit_block in [try_exit, catch_exit, finally_exit]:
            if exit_block and exit_block.id not in self.exit_blocks:
                exit_block.add_successor(join_block.id)
                join_block.add_predecessor(exit_block.id)
        
        self._current_block = join_block
    
    def _create_phi_nodes_for_join(self, join_block: BasicBlock, branch_blocks: List[BasicBlock]) -> None:
        """
        Create phi nodes at join point for variables defined in branches.
        
        Args:
            join_block: The block where branches merge
            branch_blocks: The blocks from different branches
        """
        # Collect all variables defined in any branch
        all_defined_vars = set()
        for block in branch_blocks:
            all_defined_vars.update(block.defined_vars)
        
        # Create phi node for each variable
        phi_nodes = []
        for var in all_defined_vars:
            phi = PhiNode(variable=var, block_id=join_block.id)
            phi_nodes.append(phi)
        
        if phi_nodes:
            self.phi_nodes[join_block.id] = phi_nodes
            logger.debug(f"Created {len(phi_nodes)} phi nodes at {join_block.id}")
    
    def get_reachable_blocks(self, from_block: str) -> Set[str]:
        """
        Get all blocks reachable from a given block.
        
        Args:
            from_block: Starting block ID
        
        Returns:
            Set of reachable block IDs
        """
        if from_block not in self.blocks:
            return set()
        
        reachable = set()
        to_visit = [from_block]
        
        while to_visit:
            current = to_visit.pop()
            if current in reachable:
                continue
            
            reachable.add(current)
            block = self.blocks[current]
            
            for successor in block.successors:
                if successor not in reachable:
                    to_visit.append(successor)
        
        return reachable
    
    def is_reachable(self, from_block: str, to_block: str) -> bool:
        """
        Check if to_block is reachable from from_block.
        
        Args:
            from_block: Starting block ID
            to_block: Target block ID
        
        Returns:
            True if reachable, False otherwise
        """
        return to_block in self.get_reachable_blocks(from_block)
    
    def dominates(self, dominator: str, dominated: str) -> bool:
        """
        Check if dominator block dominates dominated block.
        
        A block A dominates block B if every path from entry to B goes through A.
        
        Args:
            dominator: Potential dominator block ID
            dominated: Potentially dominated block ID
        
        Returns:
            True if dominator dominates dominated
        """
        if dominator == dominated:
            return True
        
        if dominator not in self.blocks or dominated not in self.blocks:
            return False
        
        # Simple check: remove dominator and see if dominated is still reachable from entry
        # If not reachable, then dominator dominates it
        
        # Save original successors
        dom_block = self.blocks[dominator]
        original_succs = dom_block.successors.copy()
        
        # Temporarily remove dominator's edges
        dom_block.successors = []
        
        # Check reachability
        reachable = self.is_reachable(self.entry_block, dominated)
        
        # Restore edges
        dom_block.successors = original_succs
        
        # If dominated is not reachable without dominator, then dominator dominates it
        return not reachable
    
    def find_block_for_line(self, line_number: int) -> Optional[BasicBlock]:
        """
        Find the block containing a given line number.
        
        Args:
            line_number: Line number to search for
        
        Returns:
            BasicBlock containing the line, or None
        """
        for block in self.blocks.values():
            if block.start_line and block.end_line:
                if block.start_line <= line_number <= block.end_line:
                    return block
        return None
    
    def __repr__(self) -> str:
        return (
            f"CFG(function={self.function_name}, blocks={len(self.blocks)}, "
            f"entry={self.entry_block}, exits={len(self.exit_blocks)})"
        )
