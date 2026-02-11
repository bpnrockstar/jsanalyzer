"""
Dependency Auditor.
Checks for Dependency Confusion (internal packages) and collects external script references.
"""

import logging
import re
from typing import List, Any

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class DependencyAuditor:
    """
     audits dependencies.
    """
    
    # Heuristic for internal packages: @scope/pkg or internal-*
    # And specifically looks for 404 candidates (external CDNs that might be dead)
    # But for static analysis, we just report the reference.
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            ast = source_code.ast
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
            ast = self.parser.parse(self.source_code)

        findings = []
        if not ast:
            return findings
        
        # Walk AST for imports/requires
        for node in self.parser.walk(ast):
            # ImportDeclaration
            if node.type == 'ImportDeclaration':
                source = getattr(node.node, 'source', None)
                if source and hasattr(source, 'value'):
                    val = source.value
                    f = self._check_dependency(val, node.line, file_path)
                    if f: findings.append(f)
                    
            # CallExpression (require/import())
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee == 'require' or callee == 'import':
                    args = getattr(node.node, 'arguments', [])
                    if args and len(args) > 0 and args[0].type == 'Literal':
                         val = args[0].value
                         f = self._check_dependency(val, node.line, file_path)
                         if f: findings.append(f)

        return findings

    def _check_dependency(self, dep_name: str, line: int, file_path: str) -> Finding:
        # Check for internal package patterns (Dependency Confusion)
        # e.g. @company/foo, internal-utils
        if dep_name.startswith('@') and '/' in dep_name:
             # Potential scoped package - check if it looks private
             # Heuristic: if scope is generic like @angular, skip?
             # For now, flag all scoped packages as potential confusion candidates if active verification fails
             # But here we are static. We flag as INFO/LOW.
             if not any(x in dep_name for x in ['@angular', '@react', '@types', '@babel']):
                 return Finding(
                    vulnerability_type=VulnerabilityType.DEPENDENCY_CONFUSION,
                    title=f"Scoped Dependency: {dep_name}",
                    description=f"Found scoped dependency `{dep_name}`. If this is an internal package not claimed on public NPM, it is vulnerable to Dependency Confusion.",
                    severity=Severity.LOW, # High if verified missing
                    source_url=file_path,
                    location=Location(file_path=file_path, line_start=line, line_end=line, code_snippet=dep_name),
                    metadata={"dependency": dep_name}
                )
        
        # Check for external scripts (Subdomain Takeover candidates)
        # e.g. https://...
        if dep_name.startswith('http') and '.js' in dep_name:
             return Finding(
                vulnerability_type=VulnerabilityType.SUBDOMAIN_TAKEOVER, # Using generic type or mapping to Info
                title=f"External Script Reference: {dep_name}",
                description=f"Refers to external script `{dep_name}`. Verify if domain is active.",
                severity=Severity.INFO,
                source_url=file_path,
                location=Location(file_path=file_path, line_start=line, line_end=line, code_snippet=dep_name),
                metadata={"url": dep_name}
            )
            
        return None
