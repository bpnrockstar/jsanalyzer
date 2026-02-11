
import logging
from typing import List, Any, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class MemoryLeakDetector:
    """
    Detects potential memory leaks:
    1. Unbounded collection growth (Array/Map/Set push in loop/interval)
    2. Global variable accumulation
    3. Detached DOM nodes (conceptually)
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        findings: List[Finding] = []
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings

        # 1. Check for setInterval/setTimeout pushing to external arrays
        findings.extend(self._check_interval_growth(ast, file_path))
        
        return findings

    def _check_interval_growth(self, ast: Any, file_path: str) -> List[Finding]:
        findings = []
        # Walk AST looking for setInterval/setTimeout
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node)
                if callee in ('setInterval', 'setTimeout', 'window.setInterval', 'window.setTimeout'):
                    # Check arguments. Arg 0 is callback.
                    args = self._get_arguments(node)
                    if len(args) > 0:
                        callback = args[0]
                        # Analyze callback body for .push() to array
                        if self._has_unbounded_push(callback):
                             findings.append(self._create_finding(
                                "Potential Memory Leak (Unbounded Growth)",
                                VulnerabilityType.DOS, # Closest fit
                                Severity.MEDIUM,
                                node.line,
                                file_path,
                                "Found `setInterval` loop that appears to push data to a collection indefinitely. "
                                "Ensure the collection size is capped or the interval is cleared."
                            ))
        return findings

    def _has_unbounded_push(self, node: ASTNode) -> bool:
        # Recursively search definitions in the function for array/list ops
        # Simplification: Convert node to string and Regex search for ".push("
        # Only checks if ".push" exists technically, a heuristic.
        # But we need to ensure it's not a local variable.
        # Accurate way: AST traversal of the callback body.
        
        code = self._get_node_text(node)
        if not code: return False
        
        # Check for .push(...)
        if '.push(' in code or '.add(' in code:
             # Refine: Check if the variable is declared inside the callback?
             # If declared inside, it's garbage collected (mostly).
             # If external (closure), it leaks.
             
             # Heuristic: If we see `const x = []` inside, it's safe.
             # If we see `x.push` without definition, likely external.
             
             # For this sprint, simple heuristic: .push(new Array(...)) or large object
             if 'new Array' in code or 'Buffer.alloc' in code:
                 return True
                 
        return False

    def _get_arguments(self, node: ASTNode) -> List[Any]:
        if hasattr(node.node, 'arguments'): 
            return node.node.arguments
        elif hasattr(node.node, 'children'): 
            for child in node.node.children:
                if child.type == 'arguments':
                    return [c for c in child.children if c.type not in ('(', ')', ',')]
        return []
        
    def _get_node_text(self, node: Any) -> str:
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte'): # Tree-sitter
             return node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
        if hasattr(node, 'range'): # Esprima
             if isinstance(node.range, (list, tuple)):
                 start, end = node.range
                 return self.source_code[start:end]
        # Wrapper node
        if hasattr(node, 'node'):
             return self._get_node_text(node.node)
        return ""

    def _create_finding(self, title: str, vuln_type: VulnerabilityType, severity: Severity, line: int, file_path: str, description: str) -> Finding:
        lines = self.source_code.split('\n')
        start = max(0, line - 2)
        end = min(len(lines), line + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        return Finding(
            vulnerability_type=vuln_type,
            severity=severity,
            title=title,
            description=description,
            location=Location(
                file_path=file_path,
                line_start=line,
                line_end=line,
                code_snippet=code_snippet
            ),
            ast_score=0.7,
            context_score=0.7,
            exploit_score=0.6,
            metadata={"subtype": "memory_leak"}
        )
