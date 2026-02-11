"""
Shared Semantic Model - Single source of truth for all detectors
Replaces isolated analysis with unified program understanding
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class DataFlowType(Enum):
    """Types of data flows."""
    TAINT = "taint"
    CONTROL = "control"
    DATA_DEPENDENCY = "data_dependency"


@dataclass
class ProgramSemanticModel:
    """
    Unified semantic understanding of the JavaScript program.
    
    All detectors read from this model instead of re-analyzing.
    This eliminates redundant parsing and enables cross-detector correlation.
    """
    
    # AST and structure
    file_path: str
    source_code: str
    ast: Any = None
    
    # Flow analysis
    taint_flows: List[Any] = field(default_factory=list)
    call_graph: Optional[Any] = None
    symbolic_state: Optional[Any] = None
    
    # Variable analysis
    user_controlled_vars: Set[str] = field(default_factory=set)
    sensitive_vars: Set[str] = field(default_factory=set)
    constant_vars: Dict[str, Any] = field(default_factory=dict)
    
    # Function analysis
    functions: Dict[str, Any] = field(default_factory=dict)
    entry_points: List[str] = field(default_factory=list)
    
    # Security properties
    sanitizers_found: List[str] = field(default_factory=list)
    dangerous_sinks: List[Dict] = field(default_factory=list)
    user_sources: List[Dict] = field(default_factory=list)
    
    # Metadata
    is_minified: bool = False
    is_webpack: bool = False
    framework: Optional[str] = None  # React, Vue, Angular, etc.
    contains_http_code: bool = False
    
    def get_taint_for_variable(self, var_name: str) -> Optional[Any]:
        """Get symbolic taint information for a variable."""
        if self.symbolic_state and hasattr(self.symbolic_state, 'memory'):
            return self.symbolic_state.memory.get(var_name)
        return None
    
    def is_variable_tainted(self, var_name: str) -> bool:
        """Check if variable is user-controlled."""
        if var_name in self.user_controlled_vars:
            return True
        abstract_val = self.get_taint_for_variable(var_name)
        if abstract_val and hasattr(abstract_val, 'is_tainted'):
            return abstract_val.is_tainted()
        return False
    
    def get_flows_to_sink(self, sink_name: str) -> List[Any]:
        """Get all taint flows to a specific sink."""
        return [f for f in self.taint_flows 
                if hasattr(f, 'sink') and f.sink.name == sink_name]
    
    def get_flows_from_source(self, source_name: str) -> List[Any]:
        """Get all taint flows from a specific source."""
        return [f for f in self.taint_flows 
                if hasattr(f, 'source') and f.source.name == source_name]
    
    def has_framework_component(self, framework: str) -> bool:
        """Check if code uses a specific framework."""
        return self.framework and self.framework.lower() == framework.lower()


class SemanticModelBuilder:
    """Builds the shared semantic model from code."""
    
    def __init__(self):
        from jsanalyzer.analysis.ast_parser import ASTParser
        
        self.ast_parser = ASTParser()
        
        # Lazy-load heavy components
        self._taint_engine = None
        self._symbolic_executor = None
        self._call_graph_builder = None
    
    @property
    def taint_engine(self):
        """Lazy-load taint engine."""
        if self._taint_engine is None:
            try:
                from jsanalyzer.analysis.taint_engine import TaintEngine
                self._taint_engine = TaintEngine()
            except ImportError:
                logger.warning("TaintEngine not available")
        return self._taint_engine
    
    @property
    def symbolic_executor(self):
        """Lazy-load symbolic executor."""
        if self._symbolic_executor is None:
            try:
                from jsanalyzer.analysis.symbolic_executor import SymbolicExecutor
                self._symbolic_executor = SymbolicExecutor()
            except ImportError:
                logger.warning("SymbolicExecutor not available")
        return self._symbolic_executor
    
    @property
    def call_graph_builder(self):
        """Lazy-load call graph builder."""
        if self._call_graph_builder is None:
            try:
                from jsanalyzer.analysis.call_graph import CallGraph
                self._call_graph_builder = CallGraph()
            except ImportError:
                logger.warning("CallGraph not available")
        return self._call_graph_builder
    
    def build_model(self, code: str, file_path: str) -> ProgramSemanticModel:
        """
        Build complete semantic model for JavaScript code.
        
        This is the SINGLE analysis pass - all detectors use this result.
        
        Args:
            code: JavaScript source code
            file_path: Path to the file
        
        Returns:
            ProgramSemanticModel with all analysis results
        """
        model = ProgramSemanticModel(
            file_path=file_path,
            source_code=code
        )
        
        # Parse AST (once)
        model.ast = self.ast_parser.parse(code)
        if not model.ast:
            logger.warning(f"Failed to parse {file_path}")
            return model
        
        # Detect framework
        model.framework = self._detect_framework(code)
        
        # Detect code characteristics
        model.is_minified = self._is_minified(code)
        model.is_webpack = 'webpack' in code or '__webpack' in code
        model.contains_http_code = self._has_http_code(code)
        
        # Build call graph (once)
        if self.call_graph_builder:
            try:
                model.call_graph = self.call_graph_builder.build(code)
                if model.call_graph:
                    model.functions = getattr(model.call_graph, 'functions', {})
            except Exception as e:
                logger.debug(f"Call graph failed: {e}")
        
        # Run symbolic execution (once)
        if self.symbolic_executor:
            try:
                model.symbolic_state = self.symbolic_executor.execute(model.ast, code)
                
                # Extract user-controlled variables
                if model.symbolic_state and hasattr(model.symbolic_state, 'memory'):
                    for var_name, abstract_val in model.symbolic_state.memory.items():
                        if hasattr(abstract_val, 'is_tainted') and abstract_val.is_tainted():
                            model.user_controlled_vars.add(var_name)
            except Exception as e:
                logger.debug(f"Symbolic execution failed: {e}")
        
        # Run taint analysis (once)
        if self.taint_engine:
            try:
                from jsanalyzer.core.parsed_file import ParsedFile
                parsed = ParsedFile(content=code, url=file_path, file_path=file_path, ast=model.ast)
                model.taint_flows = self.taint_engine.analyze(parsed)
            except Exception as e:
                logger.debug(f"Taint analysis failed: {e}")
        
        # Identify sensitive variables
        model.sensitive_vars = self._find_sensitive_vars(model.ast)
        
        # Identify sinks and sources
        model.dangerous_sinks = self._find_sinks(model.ast)
        model.user_sources = self._find_sources(model.ast)
        
        logger.info(f"Built semantic model for {file_path}: "
                   f"{len(model.user_controlled_vars)} tainted vars, "
                   f"{len(model.dangerous_sinks)} sinks, "
                   f"{len(model.taint_flows)} flows")
        
        return model
    
    def _detect_framework(self, code: str) -> Optional[str]:
        """Detect which framework the code uses."""
        if 'React' in code or 'jsx' in code.lower() or 'createElement' in code:
            return 'React'
        if 'Vue' in code or 'v-' in code:
            return 'Vue'
        if 'angular' in code.lower() or 'ng-' in code:
            return 'Angular'
        if 'svelte' in code.lower():
            return 'Svelte'
        return None
    
    def _is_minified(self, code: str) -> bool:
        """Check if code is minified."""
        lines = code.split('\n')
        if not lines:
            return False
        avg_line_length = sum(len(line) for line in lines) / len(lines)
        return avg_line_length > 200  # Minified has very long lines
    
    def _has_http_code(self, code: str) -> bool:
        """Check if file has HTTP-related code."""
        http_indicators = [
            'fetch', 'axios', 'XMLHttpRequest', 'http.', 'https.',
            'request(', 'got(', '.goto(', 'redirect',
        ]
        return any(ind in code for ind in http_indicators)
    
    def _find_sensitive_vars(self, ast) -> Set[str]:
        """Find variables that might contain sensitive data."""
        sensitive = set()
        keywords = ['password', 'token', 'secret', 'key', 'auth', 'apikey', 
                   'credential', 'private', 'ssn', 'credit']
        
        for node in self.ast_parser.walk(ast):
            if node.type == 'identifier':
                name = node.text.decode() if isinstance(node.text, bytes) else str(node.text)
                if any(kw in name.lower() for kw in keywords):
                    sensitive.add(name)
        
        return sensitive
    
    def _find_sinks(self, ast) -> List[Dict]:
        """Find dangerous sinks in the code."""
        sinks = []
        dangerous = ['innerHTML', 'outerHTML', 'eval', 'document.write', 
                    'setTimeout', 'setInterval', 'Function']
        
        for node in self.ast_parser.walk(ast):
            if node.type == 'member_expression':
                member = node.child_by_field_name('property')
                if member:
                    name = member.text.decode() if isinstance(member.text, bytes) else str(member.text)
                    if name in dangerous:
                        sinks.append({
                            'name': name,
                            'line': node.start_point[0] + 1,
                            'type': 'dom_xss'
                        })
            elif node.type == 'call_expression':
                func = node.child_by_field_name('function')
                if func:
                    name = func.text.decode() if isinstance(func.text, bytes) else str(func.text)
                    if name in dangerous:
                        sinks.append({
                            'name': name,
                            'line': node.start_point[0] + 1,
                            'type': 'code_injection'
                        })
        
        return sinks
    
    def _find_sources(self, ast) -> List[Dict]:
        """Find user input sources."""
        sources = []
        user_sources = [
            'location.search', 'location.hash', 'location.href',
            'URLSearchParams', 'window.name', 'document.referrer',
            'postMessage'
        ]
        
        for node in self.ast_parser.walk(ast):
            if node.type == 'member_expression':
                text = node.text.decode() if isinstance(node.text, bytes) else str(node.text)
                for source in user_sources:
                    if source in text:
                        sources.append({
                            'name': source,
                            'line': node.start_point[0] + 1,
                            'type': 'user_input'
                        })
        
        return sources
