
import logging
from typing import List, Any, Dict, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class RaceConditionDetector:
    """
    Detects Time-of-Check Time-of-Use (TOCTOU) race conditions.
    
    Pattern:
    - Check: fs.exists(path), fs.access(path), fs.stat(path)
    - Use: fs.open(path), fs.readFile(path), fs.writeFile(path)
    - Context: Within same execution flow (heuristic based on variable tracking)
    """
    
    CHECK_FUNCTIONS = {
        'fs.exists', 'fs.access', 'fs.stat', 'fs.lstat', 'path.exists',
        'fs.existsSync', 'fs.accessSync', 'fs.statSync', 'fs.lstatSync'
    }
    USE_FUNCTIONS = {
        'fs.open', 'fs.readFile', 'fs.writeFile', 'fs.unlink', 'fs.mkdir', 'fs.rmdir',
        'fs.openSync', 'fs.readFileSync', 'fs.writeFileSync', 'fs.unlinkSync', 'fs.mkdirSync', 'fs.rmdirSync'
    }
    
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

        # Track checks: var_name -> (line, node)
        # Reset on function definition? Heuristic: simple scan is fine for now.
        # Ideally we'd track scopes. For now, track global 'last checked'.
        # To reduce FPs, maybe limit distance (lines)?
        last_checks: Dict[str, Any] = {}
        
        # Walk AST
        for node in self.parser.walk(ast):
            if node.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node)
                if not callee: continue
                
                # Check arguments
                args = self._get_arguments(node)
                if not args: continue
                
                # Get first argument (path) name
                path_arg = args[0]
                path_name = self.parser.get_identifier_name(path_arg)
                
                if not path_name: continue
                
                # print(f"DEBUG: Race check: {callee} with path {path_name}")
                print(f"DEBUG: Race check: {callee} with path {path_name}")
                if callee in self.CHECK_FUNCTIONS:
                    last_checks[path_name] = node
                    
                elif callee in self.USE_FUNCTIONS:
                    if path_name in last_checks:
                        check_node = last_checks[path_name]
                        # Verify order (check must be before use)
                        if check_node.line < node.line:
                            # Verify distance? If too far, maybe unrelated.
                            # But standard rule: DON'T use fs.exists before open.
                            print(f"DEBUG: Race condition found! {path_name}")
                            findings.append(self._create_finding(
                                node,
                                check_node, 
                                path_name, 
                                callee, 
                                file_path
                            ))
                            # Remove from check to avoid duplicate reporting?
                            # del last_checks[path_name] 

        return findings

    def _get_arguments(self, node: ASTNode) -> List[Any]:
        if hasattr(node.node, 'arguments'): 
            return node.node.arguments
        elif hasattr(node.node, 'children'): 
             for child in node.node.children:
                if child.type == 'arguments':
                    return [c for c in child.children if c.type not in ('(', ')', ',')]
        return []

    def _create_finding(self, use_node: ASTNode, check_node: ASTNode, var_name: str, use_func: str, file_path: str) -> Finding:
        lines = self.source_code.split('\n')
        start = max(0, check_node.line - 2)
        end = min(len(lines), use_node.line + 2)
        code_snippet = '\n'.join(lines[start:end])
        
        check_func = self.parser.get_callee_name(check_node)
        
        return Finding(
            vulnerability_type=VulnerabilityType.RACE_CONDITION,
            severity=Severity.MEDIUM,
            title="Potential TOCTOU Race Condition",
            description=f"Found file check `{check_func}({var_name})` followed by usage `{use_func}({var_name})`. "
                        f"This creates a Time-of-Check Time-of-Use (TOCTOU) race condition. "
                        f"Do not check for existence before opening; handle errors directly.",
            location=Location(
                file_path=file_path,
                line_start=check_node.line,
                line_end=use_node.line,
                code_snippet=code_snippet
            ),
            ast_score=0.85,
            context_score=0.8,
            exploit_score=0.6
        )
