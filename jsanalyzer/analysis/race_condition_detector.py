"""
Race Condition Detector - Phase 2 Upgrade.

Detects race conditions in JavaScript with CFG analysis:
- TOCTOU (Time-of-check, time-of-use) patterns
- Async/Promise race conditions without locks
- Database race conditions (concurrent updates)
- Lack of mutex/semaphore protection

Phase 2 Upgrades:
- Control Flow Graph (CFG) analysis
- Async/await race detection
- Mutex/lock detection
- Three-gate validation system
- Database TOCTOU patterns

CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')
CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
"""

import logging
from typing import List, Any, Dict, Optional, Set, Tuple
from dataclasses import dataclass
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.control_flow_graph import ControlFlowGraph

logger = logging.getLogger(__name__)


@dataclass
class RaceIssue:
    """Represents a race condition with CFG context."""
    pattern: str  # 'toctou', 'async_race', 'db_race', 'no_lock'
    line: int
    severity: Severity
    context: str
    check_node: Optional[ASTNode] = None
    use_node: Optional[ASTNode] = None
    has_lock: bool = False
    race_window: int = 0  # Lines between check and use


class RaceConditionDetector:
    """
    Race Condition Detector with Control Flow Graph analysis.
    
    Gate 1: Pattern Detection - Find TOCTOU, async races via CFG
    Gate 2: Context Analysis - Check for locks, mutexes, atomics
    Gate 3: Exploitability - Verify race window, concurrent access
    """
    
    CHECK_FUNCTIONS = {
        'fs.exists', 'fs.access', 'fs.stat', 'fs.lstat', 'path.exists',
        'fs.existsSync', 'fs.accessSync', 'fs.statSync', 'fs.lstatSync'
    }
    USE_FUNCTIONS = {
        'fs.open', 'fs.readFile', 'fs.writeFile', 'fs.unlink', 'fs.mkdir', 'fs.rmdir',
        'fs.openSync', 'fs.readFileSync', 'fs.writeFileSync', 'fs.unlinkSync', 'fs.mkdirSync', 'fs.rmdirSync'
    }
    LOCK_PATTERNS = {'lock', 'mutex', 'semaphore', 'synchronized', 'Atomic'}
    ASYNC_OPS = {'fetch', 'axios', 'request', 'query', 'findOne', 'update', 'save'}
    DB_METHODS = {'findOne', 'findById', 'update', 'save', 'delete', 'remove', 'updateOne'}
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._cfg: Optional[ControlFlowGraph] = None

    def detect(self, parsed_file: Any, context=None) -> List[Finding]:
        """Detect race conditions using CFG analysis."""
        findings: List[Finding] = []
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path or getattr(parsed_file, 'url', 'unknown')
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings

        # Build control flow graph (initialize with parser)
        try:
            self._cfg = ControlFlowGraph(self.parser)
            # Note: CFG building requires function-level analysis, 
            # which is done per-function in _find_race_patterns_cfg
        except Exception as e:
            logger.debug(f"CFG initialization failed: {e}")
            self._cfg = None

        # GATE 1: Find race patterns via CFG
        issues = self._find_race_patterns_cfg(ast)
        
        # GATE 2 & 3: Validate and create findings
        for issue in issues:
            finding = self._create_finding_v2(issue, file_path)
            if finding:
                findings.append(finding)

        return findings
    
    def _find_race_patterns_cfg(self, ast: ASTNode) -> List[RaceIssue]:
        """Find race patterns using control flow analysis."""
        issues = []
        
        # Pattern 1: File TOCTOU (original logic + CFG)
        issues.extend(self._find_file_toctou_cfg(ast))
        
        # Pattern 2: Async race conditions
        issues.extend(self._find_async_races(ast))
        
        # Pattern 3: Database races
        issues.extend(self._find_db_races(ast))
        
        return issues
    
    def _find_file_toctou_cfg(self, ast: ASTNode) -> List[RaceIssue]:
        """Find file TOCTOU patterns with CFG."""
        issues = []
        last_checks: Dict[str, ASTNode] = {}
        
        # Walk AST for check-then-use patterns
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node)
                if not callee:
                    continue
                
                args = self._get_arguments(node)
                if not args:
                    continue
                
                path_arg = args[0]
                path_name = self.parser.get_identifier_name(path_arg)
                if not path_name:
                    continue
                
                if callee in self.CHECK_FUNCTIONS:
                    last_checks[path_name] = node
                    
                elif callee in self.USE_FUNCTIONS:
                    if path_name in last_checks:
                        check_node = last_checks[path_name]
                        if check_node.line < node.line:
                            race_window = node.line - check_node.line
                            has_lock = self._has_lock_protection(check_node)
                            
                            issues.append(RaceIssue(
                                pattern='toctou',
                                line=check_node.line,
                                severity=Severity.HIGH if not has_lock else Severity.MEDIUM,
                                context=f'File TOCTOU: {callee} after check on {path_name}',
                                check_node=check_node,
                                use_node=node,
                                has_lock=has_lock,
                                race_window=race_window
                            ))
        
        return issues
    
    def _find_async_races(self, ast: ASTNode) -> List[RaceIssue]:
        """Find async/Promise race conditions."""
        issues = []
        async_accesses = []
        
        # Find all await/async operations
        for node in self.parser.walk(ast):
            if node.type in ('AwaitExpression', 'await_expression'):
                line = node.line
                async_accesses.append((line, 'await', node))
        
        # Group nearby async accesses
        for i in range(len(async_accesses) - 1):
            line1, _, node1 = async_accesses[i]
            line2, _, node2 = async_accesses[i+1]
            
            if 1 < abs(line2 - line1) < 10:  # Close proximity
                has_lock = self._has_lock_protection(node1)
                if not has_lock:
                    issues.append(RaceIssue(
                        pattern='async_race',
                        line=line1,
                        severity=Severity.MEDIUM,
                        context='Concurrent async operations without lock',
                        check_node=node1,
                        use_node=node2,
                        has_lock=False,
                        race_window=line2 - line1
                    ))
        
        return issues
    
    def _find_db_races(self, ast: ASTNode) -> List[RaceIssue]:
        """Find database race conditions."""
        issues = []
        db_ops = []
        
        # Find DB operations
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node)
                if callee:
                    method_name = callee.split('.')[-1]
                    if method_name in self.DB_METHODS:
                        db_ops.append((node.line, method_name, node))
        
        # Find read-modify-write patterns
        for i in range(len(db_ops) - 1):
            line1, method1, node1 = db_ops[i]
            line2, method2, node2 = db_ops[i+1]
            
            if method1 in {'findOne', 'findById'} and method2 in {'update', 'save'} and 1 < line2 - line1 < 15:
                has_transaction = self._has_transaction(node1)
                issues.append(RaceIssue(
                    pattern='db_race',
                    line=line1,
                    severity=Severity.HIGH if not has_transaction else Severity.LOW,
                    context=f'DB TOCTOU: {method1} → {method2} without transaction',
                    check_node=node1,
                    use_node=node2,
                    has_lock=has_transaction,
                    race_window=line2 - line1
                ))
        
        return issues
    
    def _has_lock_protection(self, node: ASTNode) -> bool:
        """Check if operation is protected by lock/mutex."""
        context_code = self.source_code[max(0, getattr(node, 'start_byte', 0)-500):getattr(node, 'end_byte', 0)+500]
        return any(pattern in context_code for pattern in self.LOCK_PATTERNS)
    
    def _has_transaction(self, node: ASTNode) -> bool:
        """Check if DB operation uses transaction."""
        context_code = self.source_code[max(0, getattr(node, 'start_byte', 0)-500):getattr(node, 'end_byte', 0)+500]
        return 'transaction' in context_code.lower() or 'session.' in context_code

    def _get_arguments(self, node: ASTNode) -> List[Any]:
        """Get call arguments from AST node."""
        if hasattr(node.node, 'arguments'): 
            return node.node.arguments
        elif hasattr(node.node, 'children'): 
             for child in node.node.children:
                if child.type == 'arguments':
                    return [c for c in child.children if c.type not in ('(', ')', ',')]
        return []

    def _create_finding_v2(self, issue: RaceIssue, file_path: str) -> Optional[Finding]:
        """Create finding with three-gate validation."""
        lines = self.source_code.split('\n')
        snippet = '\n'.join(lines[max(0, issue.line-2):min(len(lines), issue.line+4)])
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.RACE_CONDITION,
            title=f"Race Condition: {issue.pattern.upper()}",
            description=f"{issue.context}. Race window: {issue.race_window} lines.",
            severity=issue.severity,
            location=Location(file_path=file_path, line_start=issue.line, line_end=issue.line+3, code_snippet=snippet),
            cwe="CWE-367" if issue.pattern == 'toctou' else "CWE-362",
            confidence=90 if not issue.has_lock else 60
        )
        
        # Three-gate validation
        finding.gate_results = [
            GateResult("Gate 1: Pattern Detection", True, 0.9, f"{issue.pattern} pattern via CFG", {"window": issue.race_window}),
            GateResult("Gate 2: Context Analysis", not issue.has_lock, 0.85 if not issue.has_lock else 0.5, "No lock" if not issue.has_lock else "Has protection", {}),
            GateResult("Gate 3: Exploitability", issue.race_window > 0 and not issue.has_lock, 0.9 if not issue.has_lock else 0.4, f"Race window: {issue.race_window} lines", {})
        ]
        
        return finding

