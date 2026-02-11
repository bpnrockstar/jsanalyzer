"""
Claude-Style Security Analysis Engine - Main orchestrator for semantic reasoning
Transforms traditional pattern scanner into LLM-style understanding system
"""

import logging
import time
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed

# Import our LLM-style reasoning components
from jsanalyzer.analysis.intent_classifier import IntentClassifier, FunctionIntent
from jsanalyzer.analysis.variable_semantics import VariableSemantics, VariableSemantic
from jsanalyzer.analysis.business_logic_reasoner import BusinessLogicReasoner, BusinessLogicFinding
from jsanalyzer.analysis.context_scorer import ContextScorer, ContextualScore, ConfidenceLevel

# Import existing components
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.detector import Analyzer

logger = logging.getLogger(__name__)

@dataclass
class ClaudeAnalysisResult:
    """Complete analysis result with semantic understanding"""
    file_path: str
    total_functions: int
    analyzed_functions: int
    semantic_findings: List[Dict]
    business_logic_findings: List[BusinessLogicFinding]
    contextual_scores: List[ContextualScore]
    execution_time: float
    analysis_summary: Dict[str, Any]

class ClaudeStyleEngine:
    """
    Main orchestrator for LLM-style JavaScript security analysis.
    
    Analysis Pipeline:
    1. Parse AST and extract functions
    2. Classify function intents (payment, admin, auth, etc.)
    3. Analyze variable semantics (payment_amount, privilege_flag, etc.)
    4. Apply business logic reasoning 
    5. Calculate sophisticated confidence scores
    6. Filter and rank findings by semantic relevance
    
    This transforms pattern-matching into semantic understanding.
    """
    
    def __init__(self, enable_parallel=True, max_workers=4):
        self.enable_parallel = enable_parallel
        self.max_workers = max_workers
        
        # Initialize LLM-style reasoning components
        self.intent_classifier = IntentClassifier()
        self.variable_semantics = VariableSemantics()
        self.business_logic_reasoner = BusinessLogicReasoner()
        self.context_scorer = ContextScorer()
        
        # Initialize traditional components (for hybrid approach)
        self.ast_parser = ASTParser()
        self.traditional_analyzer = Analyzer()
        
        logger.info("Claude-style analysis engine initialized")
        
    def analyze_file(self, file_path: str, content: str, 
                    traditional_findings: Optional[List[Dict]] = None) -> ClaudeAnalysisResult:
        """
        Perform complete semantic security analysis on JavaScript file
        
        Args:
            file_path: Path to the file being analyzed
            content: JavaScript source code content
            traditional_findings: Optional existing findings to enhance with semantic analysis
        
        Returns:
            ClaudeAnalysisResult with semantic understanding and contextual scores
        """
        start_time = time.time()
        
        logger.info(f"Starting Claude-style analysis of {file_path}")
        
        # Parse AST and extract functions
        try:
            ast_result = self.ast_parser.parse(content)
            # Handle both tree_sitter.Tree and ASTNode objects
            if hasattr(ast_result, 'root_node'):
                # tree_sitter returns a Tree object, get the root node
                ast_node = ast_result.root_node
            else:
                ast_node = ast_result
            
            functions = self._extract_functions(ast_node)
        except Exception as e:
            logger.error(f"AST parsing failed for {file_path}: {e}")
            return self._create_error_result(file_path, str(e), time.time() - start_time)
        
        if not functions:
            logger.warning(f"No functions found in {file_path}")
            return self._create_empty_result(file_path, time.time() - start_time)
        
        # Analyze each function with semantic reasoning
        if self.enable_parallel and len(functions) > 3:
            semantic_results = self._analyze_functions_parallel(functions, file_path)
        else:
            semantic_results = self._analyze_functions_sequential(functions, file_path)
        
        # Combine with traditional findings if provided
        enhanced_findings = self._enhance_traditional_findings(
            traditional_findings or [], semantic_results, file_path
        )
        
        # Extract business logic findings
        business_findings = []
        for result in semantic_results:
            business_findings.extend(result.get('business_findings', []))
        
        # Calculate contextual scores for all findings
        contextual_scores = self._calculate_contextual_scores(
            enhanced_findings, semantic_results, file_path
        )
        
        # Generate analysis summary
        analysis_summary = self._generate_analysis_summary(
            functions, semantic_results, business_findings, contextual_scores
        )
        
        execution_time = time.time() - start_time
        
        logger.info(f"Completed Claude-style analysis of {file_path} in {execution_time:.2f}s")
        
        return ClaudeAnalysisResult(
            file_path=file_path,
            total_functions=len(functions),
            analyzed_functions=len([r for r in semantic_results if r.get('success', False)]),
            semantic_findings=enhanced_findings,
            business_logic_findings=business_findings,
            contextual_scores=contextual_scores,
            execution_time=execution_time,
            analysis_summary=analysis_summary
        )
    
    def _extract_functions(self, ast_node: ASTNode) -> List[Dict]:
        """Extract function information from AST"""
        functions = []
        
        # Use the parser's walk method for proper AST traversal
        try:
            for node in self.ast_parser.walk(ast_node):
                node_type = getattr(node, 'type', '')
                
                # Match both tree_sitter and esprima node types
                if node_type in ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 
                                'function_declaration', 'function', 'arrow_function', 'method_definition']:
                    
                    func_name = self._get_function_name(node)
                    
                    # Skip if name extraction failed or returned non-string
                    if not func_name or not isinstance(func_name, str):
                        continue
                    # Skip if name is a number (memory address), generic fallback, or anonymous
                    if func_name.isdigit() or func_name in ['unknown', 'anonymous']:
                        continue
                        
                    func_data = {
                        'name': func_name,
                        'params': self._get_function_params(node),
                        'body': self._get_function_body(node),
                        'ast_node': node,
                        'start_line': getattr(node, 'line', getattr(node, 'start_point', [0])[0] if hasattr(node, 'start_point') else 0),
                        'variables': self._extract_variables(node),
                        'function_calls': self._extract_function_calls(node)
                    }
                    functions.append(func_data)
        except Exception as e:
            logger.debug(f"Function extraction error: {e}")
        
        return functions
    
    def _get_function_name(self, func_node: ASTNode) -> str:
        """Extract function name from AST node (tree_sitter compatible)"""
        try:
            # tree_sitter approach
            if hasattr(func_node, 'child_by_field_name'):
                name_node = func_node.child_by_field_name('name')
                if name_node and hasattr(name_node, 'text'):
                    name_text = name_node.text.decode('utf-8') if isinstance(name_node.text, bytes) else name_node.text
                    # Ensure it's a valid identifier, not object representation
                    if isinstance(name_text, str) and name_text and not name_text.startswith('<'):
                        return name_text
            
            # Esprima/Acorn approach
            if hasattr(func_node, 'id') and func_node.id:
                if hasattr(func_node.id, 'name'):
                    name_val = func_node.id.name
                    # Only convert to string if it's a simple type
                    if isinstance(name_val, (str, int, float)):
                        return str(name_val)
            
            # Direct name attribute
            if hasattr(func_node, 'name') and func_node.name:
                name_val = func_node.name
                # Only convert if it's a simple value, not an object
                if isinstance(name_val, (str, int, float)):
                    return str(name_val)
            
            # Try to get text content for debugging
            if hasattr(func_node, 'text'):
                text = func_node.text.decode('utf-8') if isinstance(func_node.text, bytes) else func_node.text
                if isinstance(text, str):
                    # Extract function name from text (fallback)
                    import re
                    match = re.search(r'function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)', text)
                    if match:
                        return match.group(1)
            
            return 'anonymous'
        except Exception as e:
            return 'unknown'
    
    def _get_function_params(self, func_node: ASTNode) -> List[str]:
        """Extract parameter names from function node (tree_sitter compatible)"""
        try:
            params = []
            
            # tree_sitter approach
            if hasattr(func_node, 'child_by_field_name'):
                params_node = func_node.child_by_field_name('parameters')
                if params_node and hasattr(params_node, 'named_children'):
                    for param in params_node.named_children:
                        if hasattr(param, 'text'):
                            param_text = param.text.decode('utf-8') if isinstance(param.text, bytes) else str(param.text)
                            # Handle destructuring - just get first identifier
                            import re
                            identifiers = re.findall(r'[a-zA-Z_$][a-zA-Z0-9_$]*', param_text)
                            if identifiers:
                                params.append(identifiers[0])
            
            # Esprima/Acorn approach
            elif hasattr(func_node, 'params'):
                for param in func_node.params[:10]:  # Limit to 10
                    if hasattr(param, 'name'):
                        params.append(str(param.name))
                    elif hasattr(param, 'id') and hasattr(param.id, 'name'):
                        params.append(str(param.id.name))
                    else:
                        params.append(str(param))
            
            return params
        except Exception:
            return []
    
    def _get_function_body(self, func_node: ASTNode) -> str:
        """Extract function body as string (tree_sitter compatible)"""
        try:
            # tree_sitter approach - get text directly
            if hasattr(func_node, 'child_by_field_name'):
                body_node = func_node.child_by_field_name('body')
                if body_node and hasattr(body_node, 'text'):
                    body_text = body_node.text.decode('utf-8') if isinstance(body_node.text, bytes) else str(body_node.text)
                    return body_text[:2000]  # Limit size
            
            # Fallback: get full node text
            if hasattr(func_node, 'text'):
                text = func_node.text.decode('utf-8') if isinstance(func_node.text, bytes) else str(func_node.text)
                return text[:2000]
            
            # Esprima/Acorn approach
            if hasattr(func_node, 'body'):
                body_str = str(func_node.body)
                return body_str[:2000]
            
            return ''
        except Exception:
            return ''
    
    def _analyze_functions_parallel(self, functions: List[Dict], file_path: str) -> List[Dict]:
        """Analyze functions in parallel for better performance"""
        results = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit analysis tasks
            future_to_function = {
                executor.submit(self._analyze_single_function, func_data, file_path): func_data
                for func_data in functions
            }
            
            # Collect results
            for future in as_completed(future_to_function):
                func_data = future_to_function[future]
                try:
                    result = future.result(timeout=30)  # 30 second timeout per function
                    results.append(result)
                except Exception as e:
                    logger.error(f"Error analyzing function {func_data.get('name', 'unknown')}: {e}")
                    results.append({
                        'function_name': func_data.get('name', 'unknown'),
                        'success': False,
                        'error': str(e)
                    })
        
        return results
    
    def _analyze_functions_sequential(self, functions: List[Dict], file_path: str) -> List[Dict]:
        """Analyze functions sequentially"""
        results = []
        
        for func_data in functions:
            try:
                result = self._analyze_single_function(func_data, file_path)
                results.append(result)
            except Exception as e:
                logger.error(f"Error analyzing function {func_data.get('name', 'unknown')}: {e}")
                results.append({
                    'function_name': func_data.get('name', 'unknown'),
                    'success': False,
                    'error': str(e)
                })
        
        return results
    
    def _analyze_single_function(self, func_data: Dict, file_path: str) -> Dict:
        """Apply complete semantic analysis to a single function"""
        
        # 1. Classify function intent
        function_intent = self.intent_classifier.classify_function_intent(
            func_data['ast_node'],
            context={'file_path': file_path, 'function_name': func_data['name']}
        )
        
        # 2. Analyze variable semantics
        variable_semantics = []
        for var_data in func_data['variables']:
            semantic = self.variable_semantics.classify_variable(
                var_data.get('name', ''),
                var_data.get('assignment_context', {}),
                var_data.get('dataflow_context', {})
            )
            variable_semantics.append(semantic)
        
        # 3. Apply business logic reasoning
        business_context = {
            'file_path': file_path,
            'dataflow_analysis': func_data.get('dataflow_analysis', {}),
            'taint_analysis': func_data.get('taint_analysis', {})
        }
        
        business_findings = self.business_logic_reasoner.analyze_business_logic(
            func_data, business_context
        )
        
        # 4. Detect traditional vulnerabilities (hybrid approach)
        traditional_vulns = []
        # Note: Traditional analyzer works at file level, not function level
        # Skip for now to avoid errors
        
        return {
            'function_name': func_data['name'],
            'function_intent': function_intent,
            'variable_semantics': variable_semantics,
            'business_findings': business_findings,
            'traditional_vulnerabilities': traditional_vulns,
            'semantic_signals': {
                'intent_confidence': function_intent.confidence,
                'high_confidence_variables': [
                    vs.variable_name for vs in variable_semantics if vs.confidence > 0.7
                ],
                'business_critical': any(
                    bf.severity == 'critical' for bf in business_findings
                ),
                'semantic_categories': list(set(
                    vs.semantic_label for vs in variable_semantics
                ))
            },
            'success': True
        }
    
    def _enhance_traditional_findings(self, traditional_findings: List, 
                                    semantic_results: List[Dict], file_path: str) -> List:
        """Enhance traditional findings with semantic context"""
        enhanced = []
        
        for finding in traditional_findings:
            # Convert Finding object to dict if needed
            if hasattr(finding, '__dict__'):
                # It's a Finding object, enhance it directly
                semantic_context = self._find_semantic_context_for_finding(
                    finding, semantic_results
                )
                
                # Add semantic metadata to the Finding object
                if not finding.metadata:
                    finding.metadata = {}
                finding.metadata['semantic_context'] = semantic_context
                finding.metadata['claude_enhanced'] = True
                finding.metadata['semantic_relevance'] = self._calculate_semantic_relevance(
                    finding, semantic_context
                )
                enhanced.append(finding)
            else:
                # It's a dict, handle as before
                semantic_context = self._find_semantic_context_for_finding(
                    finding, semantic_results
                )
                
                enhanced_finding = {
                    **finding,
                    'semantic_context': semantic_context,
                    'claude_enhanced': True,
                    'semantic_relevance': self._calculate_semantic_relevance(
                        finding, semantic_context
                    )
                }
                enhanced.append(enhanced_finding)
        
        # Add pure business logic findings
        for result in semantic_results:
            for business_finding in result.get('business_findings', []):
                enhanced.append({
                    'id': f"business_{business_finding.vulnerability_class.value}_{len(enhanced)}",
                    'vulnerability_type': business_finding.vulnerability_class.value,
                    'description': business_finding.description,
                    'severity': business_finding.severity,
                    'confidence': business_finding.confidence,
                    'business_impact': business_finding.business_impact,
                    'exploitation_scenario': business_finding.exploitation_scenario,
                    'evidence': business_finding.evidence,
                    'file_path': file_path,
                    'function_name': result['function_name'],
                    'finding_type': 'business_logic',
                    'claude_enhanced': True,
                    'semantic_context': {
                        'function_intent': result.get('function_intent'),
                        'variable_semantics': result.get('variable_semantics', [])
                    }
                })
        
        return enhanced
    
    def _calculate_contextual_scores(self, findings: List, 
                                   semantic_results: List[Dict], file_path: str) -> List[ContextualScore]:
        """Calculate contextual confidence scores for all findings"""
        contextual_scores = []
        
        for finding in findings:
            try:
                # Handle both Finding objects and dicts
                if hasattr(finding, 'id'):
                    # It's a Finding object
                    finding_data = {
                        'id': str(finding.id) if hasattr(finding, 'id') else 'unknown',
                        'vulnerability_type': finding.vulnerability_type.value if hasattr(finding.vulnerability_type, 'value') else str(finding.vulnerability_type),
                        'base_confidence': finding.confidence if hasattr(finding, 'confidence') else 0.5,
                        'description': finding.description if hasattr(finding, 'description') else '',
                        'location': {
                            'file_path': file_path,
                            'code_line': finding.code_snippet if hasattr(finding, 'code_snippet') else '',
                            'line_number': finding.location.line_start if hasattr(finding, 'location') and finding.location and hasattr(finding.location, 'line_start') else 0
                        },
                        'pattern_evidence': finding.evidence if hasattr(finding, 'evidence') else {}
                    }
                    
                    semantic_context = finding.metadata.get('semantic_context', {}) if finding.metadata else {}
                    function_name = finding.metadata.get('function_name') if finding.metadata else None
                else:
                    # It's a dict
                    finding_data = {
                        'id': finding.get('id', 'unknown'),
                        'vulnerability_type': finding.get('vulnerability_type', 'unknown'),
                        'base_confidence': finding.get('confidence', 0.5),
                        'description': finding.get('description', ''),
                        'location': {
                            'file_path': file_path,
                            'code_line': finding.get('code_snippet', ''),
                            'line_number': finding.get('line', 0)
                        },
                        'pattern_evidence': finding.get('evidence', {})
                    }
                    
                    semantic_context = finding.get('semantic_context', {})
                    function_name = finding.get('function_name')
                
                # Find business context
                business_context = {
                    'business_findings': [],
                    'business_impact': '',
                    'exploitation_scenario': ''
                }
                
                # Add relevant business findings
                for result in semantic_results:
                    if result.get('function_name') == function_name:
                        business_context['business_findings'].extend(
                            result.get('business_findings', [])
                        )
                
                # Prepare dataflow context
                dataflow_context = {
                    'taint_flows': [],
                    'call_graph': {},
                    'interprocedural_evidence': {}
                }
                
                # Calculate contextual score
                score = self.context_scorer.score_finding(
                    finding_data, semantic_context, business_context, dataflow_context
                )
                
                contextual_scores.append(score)
                
            except Exception as e:
                logger.warning(f"Error calculating contextual score: {e}")
                # Skip scoring if it fails
                continue
        
        return contextual_scores
    
    def _generate_analysis_summary(self, functions: List[Dict], semantic_results: List[Dict],
                                 business_findings: List[BusinessLogicFinding], 
                                 contextual_scores: List[ContextualScore]) -> Dict[str, Any]:
        """Generate comprehensive analysis summary"""
        
        # Function intent distribution
        intent_distribution = {}
        for result in semantic_results:
            intent = result.get('function_intent')
            if intent:
                intent_distribution[intent.primary_intent] = intent_distribution.get(intent.primary_intent, 0) + 1
        
        # Variable semantic distribution
        semantic_distribution = {}
        for result in semantic_results:
            for var_semantic in result.get('variable_semantics', []):
                label = var_semantic.semantic_label
                semantic_distribution[label] = semantic_distribution.get(label, 0) + 1
        
        # Business findings by severity
        business_severity_dist = {}
        for finding in business_findings:
            business_severity_dist[finding.severity] = business_severity_dist.get(finding.severity, 0) + 1
        
        # Confidence level distribution
        confidence_dist = {}
        for score in contextual_scores:
            level = score.confidence_level.value
            confidence_dist[level] = confidence_dist.get(level, 0) + 1
        
        # Critical insights
        critical_insights = []
        
        # High-risk function intents
        critical_intents = ['payment', 'admin', 'auth']
        critical_functions = sum(intent_distribution.get(intent, 0) for intent in critical_intents)
        if critical_functions > 0:
            critical_insights.append(f"Found {critical_functions} business-critical functions")
        
        # High-confidence findings
        high_confidence_findings = len([s for s in contextual_scores if s.final_confidence > 0.7])
        if high_confidence_findings > 0:
            critical_insights.append(f"Identified {high_confidence_findings} high-confidence vulnerabilities")
        
        # Business logic issues
        critical_business_findings = len([f for f in business_findings if f.severity == 'critical'])
        if critical_business_findings > 0:
            critical_insights.append(f"Detected {critical_business_findings} critical business logic flaws")
        
        return {
            'total_functions_analyzed': len(semantic_results),
            'successful_analyses': len([r for r in semantic_results if r.get('success', False)]),
            'intent_distribution': intent_distribution,
            'semantic_distribution': semantic_distribution,
            'business_severity_distribution': business_severity_dist,
            'confidence_distribution': confidence_dist,
            'critical_insights': critical_insights,
            'semantic_enhancement_enabled': True,
            'claude_style_analysis': True
        }
    
    # Helper methods for AST processing
    def _walk_ast(self, node: ASTNode) -> List[ASTNode]:
        """Walk AST and yield all nodes"""
        # Use the parser's walk method instead of manual traversal
        try:
            return list(self.ast_parser.walk(node))
        except Exception:
            # Fallback to manual traversal
            nodes = [node]
            children = getattr(node, 'children', None)
            if children:
                for child in children:
                    nodes.extend(self._walk_ast(child))
            return nodes
    
    def _extract_variables(self, func_node: ASTNode) -> List[Dict]:
        """Extract variable information from function with semantic context"""
        variables = []
        
        try:
            for node in self._walk_ast(func_node):
                if hasattr(node, 'type') and node.type == 'VariableDeclarator':
                    # Extract variable name
                    var_name = 'unknown'
                    if hasattr(node, 'id'):
                        if hasattr(node.id, 'name'):
                            var_name = str(node.id.name)
                        else:
                            var_name = str(node.id)
                    
                    # Determine assignment context
                    assignment_type = 'uninitialized'
                    is_literal = False
                    from_user_input = False
                    
                    if hasattr(node, 'init') and node.init:
                        init_node = node.init
                        init_type = getattr(init_node, 'type', '')
                        
                        if init_type == 'CallExpression':
                            assignment_type = 'function_call'
                        elif init_type in ['Literal', 'NumericLiteral', 'StringLiteral', 'BooleanLiteral']:
                            assignment_type = 'literal'
                            is_literal = True
                        elif init_type == 'MemberExpression':
                            assignment_type = 'property_access'
                            # Check if from user input
                            init_str = str(init_node)
                            user_patterns = ['req.body', 'req.query', 'req.params', 'location.', 'URLSearchParams']
                            from_user_input = any(pattern in init_str for pattern in user_patterns)
                        elif init_type in ['ObjectExpression', 'ArrayExpression']:
                            assignment_type = 'object_literal'
                        else:
                            assignment_type = 'expression'
                    
                    variables.append({
                        'name': var_name,
                        'assignment_context': {
                            'assignment_type': assignment_type,
                            'is_parameter': False,
                            'is_literal': is_literal
                        },
                        'dataflow_context': {
                            'sources': [],
                            'taint_types': [],
                            'from_user_input': from_user_input
                        }
                    })
        except Exception as e:
            logger.debug(f"Variable extraction error: {e}")
        
        return variables
    
    def _extract_function_calls(self, func_node: ASTNode) -> List[str]:
        """Extract function call names"""
        calls = []
        for node in self._walk_ast(func_node):
            if hasattr(node, 'type') and node.type == 'CallExpression':
                if hasattr(node, 'callee'):
                    call_name = str(node.callee)
                    calls.append(call_name)
        return calls
    
    def _find_semantic_context_for_finding(self, finding, semantic_results: List[Dict]) -> Dict:
        """Find relevant semantic context for a traditional finding"""
        # Handle both Dict and Finding objects
        if hasattr(finding, 'metadata'):
            function_name = finding.metadata.get('function_name') if finding.metadata else None
        else:
            function_name = finding.get('function_name') if isinstance(finding, dict) else None
            
        for result in semantic_results:
            if result.get('function_name') == function_name:
                return {
                    'function_intent': result.get('function_intent'),
                    'variable_semantics': result.get('variable_semantics', []),
                    'semantic_signals': result.get('semantic_signals', {})
                }
        return {}
    
    def _calculate_semantic_relevance(self, finding, semantic_context: Dict) -> float:
        """Calculate how relevant the finding is given semantic context"""
        relevance = 0.5  # Base relevance
        
        # Handle both Finding objects and dicts
        if hasattr(finding, 'vulnerability_type'):
            vuln_type = finding.vulnerability_type.value if hasattr(finding.vulnerability_type, 'value') else str(finding.vulnerability_type)
        else:
            vuln_type = finding.get('vulnerability_type', '') if isinstance(finding, dict) else ''
        
        function_intent = semantic_context.get('function_intent')
        if function_intent and function_intent.confidence > 0.7:
            # High-impact intents increase relevance
            if function_intent.primary_intent in ['payment', 'admin', 'auth']:
                relevance += 0.3
        
        variable_semantics = semantic_context.get('variable_semantics', [])
        critical_vars = [vs for vs in variable_semantics 
                        if vs.risk_level == 'critical' and vs.confidence > 0.7]
        if critical_vars:
            relevance += 0.2
        
        return min(relevance, 1.0)
    
    def _create_error_result(self, file_path: str, error_message: str, execution_time: float) -> ClaudeAnalysisResult:
        """Create error result for failed analysis"""
        return ClaudeAnalysisResult(
            file_path=file_path,
            total_functions=0,
            analyzed_functions=0,
            semantic_findings=[],
            business_logic_findings=[],
            contextual_scores=[],
            execution_time=execution_time,
            analysis_summary={
                'error': error_message,
                'successful_analyses': 0,
                'claude_style_analysis': False
            }
        )
    
    def _create_empty_result(self, file_path: str, execution_time: float) -> ClaudeAnalysisResult:
        """Create empty result for files with no functions"""
        return ClaudeAnalysisResult(
            file_path=file_path,
            total_functions=0,
            analyzed_functions=0,
            semantic_findings=[],
            business_logic_findings=[],
            contextual_scores=[],
            execution_time=execution_time,
            analysis_summary={
                'total_functions_analyzed': 0,
                'successful_analyses': 0,
                'claude_style_analysis': True,
                'reason': 'no_functions_found'
            }
        )