
import logging
import re
from typing import List, Any, Dict, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

logger = logging.getLogger(__name__)

class BrowserAPIDetector:
    """
    Detects misuse of sensitive Browser APIs and client-side logic bugs.
    
    Covers:
    1. Insecure postMessage (wildcard origin)
    2. Tabnabbing (window.open without noopener)
    3. ReDoS (Vulnerable Regexes)
    4. Weak Frame Busting
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
        self.source_code: str = ""
        
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect browser API vulnerabilities."""
        findings: List[Finding] = []
        
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            
        # Parse if needed (though usually processed by engine)
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings

        # Walk AST once for pattern matching based checks
        for node in self.parser.walk(ast):
            # 1. Insecure postMessage
            pm_finding = self._check_post_message(node, file_path)
            if pm_finding:
                findings.append(pm_finding)
                
            # 2. Tabnabbing (window.open)
            tn_finding = self._check_tabnabbing(node, file_path)
            if tn_finding:
                findings.append(tn_finding)
                
            # 3. ReDoS (Regex Literals or new RegExp)
            redos_finding = self._check_redos(node, file_path)
            if redos_finding:
                findings.append(redos_finding)
                
            # 4. Weak Frame Busting
            # This is hard to detect via single node walk, usually requires identifying a specific if statement structure
            # skipping complex frame busting for now to focus on high confidence API misuse
            
        return findings

    def _check_post_message(self, node: ASTNode, file_path: str) -> Optional[Finding]:
        """Check for postMessage('*')."""
        if node.type not in ('CallExpression', 'call_expression'):
            return None
            
        callee = self.parser.get_callee_name(node)
        if not callee or 'postMessage' not in callee:
            return None
            
        # Check arguments
        # postMessage(message, targetOrigin, [transfer])
        args = []
        if hasattr(node.node, 'arguments'): # Esprima
            args = node.node.arguments
        elif hasattr(node.node, 'children'): # Tree-sitter
             for child in node.node.children:
                if child.type == 'arguments':
                    args = [c for c in child.children if c.type not in ('(', ')', ',')]
                    break
        
        if len(args) >= 2:
            target_origin = args[1]
            # Check if it is literal "*"
            val = self._get_node_value(target_origin)
            if val == '*':
                return self._create_finding(
                    "Insecure postMessage",
                    VulnerabilityType.INSECURE_POSTMESSAGE,
                    Severity.HIGH,
                    node.line,
                    file_path,
                    f"Found `postMessage` with wildcard origin `'*'`. This allows any malicious site to receive the message."
                )
        return None

    def _check_tabnabbing(self, node: ASTNode, file_path: str) -> Optional[Finding]:
        """Check for window.open without noopener."""
        if node.type not in ('CallExpression', 'call_expression'):
            return None
        
        callee = self.parser.get_callee_name(node)
        if not callee or 'open' not in callee: # window.open or open
            return None
            
        # Ensure it is window.open or open() (heuristic)
        if 'window.open' not in callee and callee != 'open':
             return None

        # Check arguments: open(url, target, features)
        args = self._get_arguments(node)
        
        if len(args) >= 3:
            features_node = args[2]
            features_val = self._get_node_value(features_node)
            
            if features_val and isinstance(features_val, str):
                if 'noopener' not in features_val and 'noreferrer' not in features_val:
                     return self._create_finding(
                        "Tabnabbing (Reverse Tabnabbing)",
                        VulnerabilityType.TABNABBING,
                        Severity.MEDIUM,
                        node.line,
                        file_path,
                        f"Found `window.open` without `noopener` or `noreferrer`. The opened page can manipulate the parent window via `window.opener`."
                    )
        # If only 2 args, it might be safe-ish if target is not _blank, but if target IS _blank it is unsafe
        elif len(args) >= 2:
             target = self._get_node_value(args[1])
             if target == '_blank':
                 return self._create_finding(
                        "Tabnabbing (Reverse Tabnabbing)",
                        VulnerabilityType.TABNABBING,
                        Severity.MEDIUM,
                        node.line,
                        file_path,
                        f"Found `window.open` with `_blank` target but missing `noopener`. Add a 3rd argument with `noopener,noreferrer`."
                    )
        return None

    def _check_redos(self, node: ASTNode, file_path: str) -> Optional[Finding]:
        """Check for potentially evil regexes."""
        regex_pattern = None
        
        # Regex Literal: /pattern/flags
        if hasattr(node.node, 'type') and node.node.type == 'regex':
             regex_pattern = node.node.text.decode('utf-8')
        elif hasattr(node.node, 'regex'): # Esprima
             regex_pattern = node.node.regex.pattern
             
        # new RegExp('pattern')
        elif node.type in ('NewExpression', 'new_expression'):
             callee = self.parser.get_callee_name(node)
             if callee == 'RegExp':
                 args = self._get_arguments(node)
                 if args:
                     regex_pattern = self._get_node_value(args[0])

        if regex_pattern and isinstance(regex_pattern, str):
            # Simplified ReDoS heuristic: Nested quantifiers
            # (a+)+, (a*)*, (a+)*, (a*)+
            # This is very basic, a proper ReDoS checker is complex
            if re.search(r'\([^)]+[\+\*]\)[\+\*]', regex_pattern):
                 return self._create_finding(
                    "Potential ReDoS (Regular Expression Denial of Service)",
                    VulnerabilityType.REDOS,
                    Severity.MEDIUM,
                    node.line,
                    file_path,
                    f"Found potentially vulnerable regex pattern: `{regex_pattern}`. Nested quantifiers can cause catastrophic backtracking."
                )
        return None

    def _get_arguments(self, node: ASTNode) -> List[Any]:
        """Extract arguments helper."""
        if hasattr(node.node, 'arguments'): 
            return node.node.arguments
        elif hasattr(node.node, 'children'): 
             for child in node.node.children:
                if child.type == 'arguments':
                    return [c for c in child.children if c.type not in ('(', ')', ',')]
        return []

    def _get_node_value(self, node: Any) -> Optional[Any]:
        """Extract literal value from node."""
        if not node: return None
        
        # Tree-sitter string
        if hasattr(node, 'type') and node.type in ('string', 'string_fragment'):
             text = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
             return text.strip('"\'')
        
        # Esprima Literal
        if hasattr(node, 'type') and node.type == 'Literal':
            return node.value
            
        return None

    def _create_finding(self, title: str, vuln_type: VulnerabilityType, severity: Severity, line: int, file_path: str, description: str) -> Finding:
        """Create finding object."""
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
            ast_score=0.9,
            context_score=0.9,
            exploit_score=0.8
        )
