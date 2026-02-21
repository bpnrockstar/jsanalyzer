"""
Semantic Taint Analyzer - Advanced taint tracking with semantic understanding

This extends the basic taint engine with:
- Promise and async/await propagation
- Event listener data flow
- Closure variable capture
- React/Vue state tracking
- Implicit flows through control structures

This addresses the #1 gap identified: "taint tracking is incomplete"
"""

import logging
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.program_behavior_model import (
    ProgramBehaviorModel, DataSource, DataSink, DataFlow, FlowType,
    Event, EventType, StateChange, StateChangeType
)
from jsanalyzer.analysis.interprocedural_analyzer import InterProceduralAnalyzer

logger = logging.getLogger(__name__)


@dataclass
class PromiseChain:
    """Represents a promise chain for tracking async taint propagation"""
    promise_var: str
    source_location: str
    tainted: bool = False
    then_callbacks: List[str] = field(default_factory=list)
    catch_callbacks: List[str] = field(default_factory=list)
    data_transforms: List[str] = field(default_factory=list)


@dataclass
class EventListener:
    """Represents an event listener that may propagate tainted data"""
    event_type: str  # 'message', 'click', 'storage', etc.
    handler_function: str
    receives_event_data: bool = True
    location: str = ""
    

@dataclass
class Closure:
    """Represents a closure that captures variables from outer scope"""
    inner_function: str
    outer_function: str
    captured_vars: List[str] = field(default_factory=list)
    tainted_captures: Set[str] = field(default_factory=set)
    location: str = ""


@dataclass
class ReactStateFlow:
    """Tracks React/Vue state and its data flow"""
    state_var: str
    setter_function: str  # setState, dispatch, commit
    tainted_by_user_input: bool = False
    used_in_render: bool = False
    used_in_effects: List[str] = field(default_factory=list)


class SemanticTaintAnalyzer:
    """
    Advanced taint analyzer that understands JavaScript semantics beyond syntax.
    
    Handles cases that basic pattern matching misses:
    - async/await and promise chains
    - Event-driven data flow
    - Closures capturing tainted variables
    - React/Vue state management
    """
    
    def __init__(self, ast_parser: Optional[ASTParser] = None):
        self.parser = ast_parser or ASTParser()
        self.model = ProgramBehaviorModel()
        
        # Advanced tracking structures
        self.promise_chains: Dict[str, PromiseChain] = {}
        self.event_listeners: List[EventListener] = []
        self.closures: List[Closure] = []
        self.react_states: Dict[str, ReactStateFlow] = {}
        
        # Variable taint status
        self.tainted_vars: Set[str] = set()
        self.sanitized_vars: Set[str] = set()
        
        # Function taint analysis
        self.tainted_functions: Dict[str, Set[int]] = {}  # func_name -> tainted param indices
        
        # Inter-procedural analysis (PHASE 11)
        self.interprocedural = InterProceduralAnalyzer()
        
    def analyze_file(self, file_path: str, content: str) -> ProgramBehaviorModel:
        """
        Perform semantic taint analysis on JavaScript file.
        Returns a complete behavior model.
        """
        logger.info(f"Starting semantic taint analysis on {file_path}")
        
        try:
            ast = self.parser.parse(content)
            root = ast.root_node if hasattr(ast, 'root_node') else ast
        except Exception as e:
            logger.error(f"Failed to parse {file_path}: {e}")
            return self.model
        
        # Phase 1: Identify all sources, sinks, and basic flows
        self._extract_sources(root, file_path)
        self._extract_sinks(root, file_path)
        
        # Phase 2: Advanced semantic analysis
        self._analyze_promises(root, file_path)
        self._analyze_event_listeners(root, file_path)
        self._analyze_closures(root, file_path)
        self._analyze_react_state(root, file_path)
        
        # Phase 3: Build complete data flows
        self._build_semantic_flows(root, file_path)
        
        # Phase 3.5: Inter-procedural flow analysis (PHASE 11)
        interprocedural_flows = self.interprocedural.analyze_interprocedural_flows(self.tainted_vars)
        for flow in interprocedural_flows:
            self.model.add_flow(flow)
        logger.debug(f"Inter-procedural analysis added {len(interprocedural_flows)} flows")
        
        # Phase 4: Detect advanced vulnerability patterns
        self._detect_async_vulnerabilities()
        self._detect_event_based_vulnerabilities()
        self._detect_closure_vulnerabilities()
        
        logger.info(f"Semantic analysis complete: {len(self.model.flows)} flows found")
        
        return self.model
        
    def _extract_sources(self, node: ASTNode, file_path: str):
        """Extract data sources (URL params, postMessage, localStorage, etc.)"""
        source_patterns = {
            'location.search': 'url_param',
            'location.hash': 'url_hash',
            'location.href': 'url',
            'URLSearchParams': 'url_param',
            'postMessage': 'postMessage',
            'localStorage.getItem': 'localStorage',
            'sessionStorage.getItem': 'sessionStorage',
            'document.cookie': 'cookie',
            'event.data': 'postMessage',
            'message.data': 'postMessage',
        }
        
        seen_sources = set()  # Deduplicate sources
        
        for ast_node in self.parser.walk(node):
            node_text = self._get_node_text(ast_node)
            
            for pattern, source_type in source_patterns.items():
                if pattern in node_text:
                    # Extract variable name
                    var_name = self._extract_assigned_variable(ast_node)
                    if var_name:
                        source_key = (source_type, var_name, file_path, self._get_line(ast_node))
                        
                        # Deduplicate
                        if source_key in seen_sources:
                            continue
                        seen_sources.add(source_key)
                        
                        source = DataSource(
                            type=source_type,
                            location=f"{file_path}:{self._get_line(ast_node)}",
                            variable_name=var_name,
                            confidence=1.0
                        )
                        self.model.add_source(source)
                        self.tainted_vars.add(var_name)
                        
    def _extract_sinks(self, node: ASTNode, file_path: str):
        """Extract dangerous sinks (eval, innerHTML, etc.)"""
        sink_patterns = {
            'eval': ('eval', 'critical'),
            'Function': ('function_constructor', 'critical'),
            '.innerHTML': ('dom_xss', 'high'),
            '.outerHTML': ('dom_xss', 'high'),
            'document.write': ('dom_xss', 'high'),
            'document.writeln': ('dom_xss', 'high'),
            '.insertAdjacentHTML': ('dom_xss', 'high'),
            'location.href': ('open_redirect', 'medium'),
            'location.assign': ('open_redirect', 'medium'),
            'window.open': ('open_redirect', 'medium'),
            'postMessage': ('postMessage_sink', 'medium'),
        }
        
        seen_sinks = set()  # Deduplicate sinks
        
        for ast_node in self.parser.walk(node):
            node_text = self._get_node_text(ast_node)
            
            for pattern, (sink_type, severity) in sink_patterns.items():
                if pattern in node_text:
                    location = f"{file_path}:{self._get_line(ast_node)}"
                    sink_key = (sink_type, location)
                    
                    # Deduplicate - only add each sink once
                    if sink_key in seen_sinks:
                        continue
                    seen_sinks.add(sink_key)
                    
                    sink = DataSink(
                        type=sink_type,
                        location=location,
                        severity=severity,
                        context={'code_snippet': node_text[:200]}  # Store code for flow analysis
                    )
                    self.model.add_sink(sink)
                    
                    # Immediately check for flows to this sink
                    self._check_flows_to_sink(sink, node_text)
    
    def _check_flows_to_sink(self, sink: DataSink, sink_code: str):
        """Check if any tainted variables flow to this sink"""
        import re
        
        # Extract variable names from sink code
        # Look for identifiers (variable names) in the code
        identifiers = re.findall(r'\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b', sink_code)
        
        # Check if any are tainted
        for var_name in identifiers:
            if var_name in self.tainted_vars and var_name not in self.sanitized_vars:
                # Find the source that tainted this variable
                for source in self.model.sources:
                    if source.variable_name == var_name:
                        # Create a direct flow
                        flow = DataFlow(
                            source=source,
                            sink=sink,
                            flow_type=FlowType.DIRECT,
                            path=[var_name]
                        )
                        self.model.add_flow(flow)
                    
    def _analyze_promises(self, node: ASTNode, file_path: str):
        """
        Analyze promise chains to understand async taint propagation.
        
        Example:
        fetch(url).then(res => res.json()).then(data => {
            element.innerHTML = data.message; // Tainted if url is tainted
        });
        """
        for ast_node in self.parser.walk(node):
            node_type = getattr(ast_node, 'type', '')
            
            # Look for Promise patterns
            if node_type in ['call_expression', 'CallExpression']:
                node_text = self._get_node_text(ast_node)
                
                # Pattern 1: fetch() returns a tainted promise
                if 'fetch(' in node_text:
                    assigned_to = self._extract_assigned_variable(ast_node)
                    if assigned_to:
                        promise = PromiseChain(
                            promise_var=assigned_to,
                            source_location=f"{file_path}:{self._get_line(ast_node)}",
                            tainted=self._is_fetch_url_tainted(ast_node)
                        )
                        self.promise_chains[assigned_to] = promise
                        
                # Pattern 2: .then() callback receives tainted data
                if '.then(' in node_text:
                    self._track_promise_callback(ast_node, 'then', file_path)
                    
                # Pattern 3: .catch() callback
                if '.catch(' in node_text:
                    self._track_promise_callback(ast_node, 'catch', file_path)
                    
    def _analyze_event_listeners(self, node: ASTNode, file_path: str):
        """
        Analyze event listeners to track event-driven data flow.
        
        Example:
        window.addEventListener('message', (event) => {
            eval(event.data); // event.data is tainted
        });
        """
        for ast_node in self.parser.walk(node):
            node_text = self._get_node_text(ast_node)
            
            # Pattern: addEventListener
            if 'addEventListener(' in node_text:
                # Extract event type and handler
                event_info = self._extract_event_listener_info(ast_node)
                if event_info:
                    listener = EventListener(
                        event_type=event_info['type'],
                        handler_function=event_info['handler'],
                        location=f"{file_path}:{self._get_line(ast_node)}"
                    )
                    self.event_listeners.append(listener)
                    
                    # Create event in behavior model
                    event = Event(
                        event_type=self._map_event_type(event_info['type']),
                        location=f"{file_path}:{self._get_line(ast_node)}",
                        handler=event_info['handler'],
                        carries_data=True
                    )
                    self.model.add_event(event)
                    
                    # Mark event parameter as tainted for certain event types
                    if event_info['type'] in ['message', 'storage', 'hashchange']:
                        # Event data is a taint source (e.g., event.data, e.data)
                        event_param = event_info.get('param', 'event')
                        
                        # Mark both the event param and event.data as tainted
                        source = DataSource(
                            type='event_data',
                            location=f"{file_path}:{self._get_line(ast_node)}",
                            variable_name=event_param,
                            confidence=0.9
                        )
                        self.model.add_source(source)
                        self.tainted_vars.add(event_param)
                        self.tainted_vars.add(f"{event_param}.data")  # Also mark event.data
                        event.data_sources.append(source)
    
    def _analyze_closures(self, node: ASTNode, file_path: str):
        """
        Analyze closures that capture variables from outer scopes.
        
        Example:
        function outer() {
            const tainted = location.hash;
            setTimeout(() => {
                eval(tainted);  // Closure captures tainted var
            }, 100);
        }
        """
        # Simplified implementation - would need full scope analysis
        function_stack = []
        
        for ast_node in self.parser.walk(node):
            node_type = getattr(ast_node, 'type', '')
            
            # Detect function definitions
            if node_type in ['function_declaration', 'FunctionDeclaration',
                            'arrow_function', 'ArrowFunctionExpression']:
                func_name = self._get_function_name(ast_node)
                
                # Track function entry
                if function_stack:
                    # This is a nested function (potential closure)
                    outer_func = function_stack[-1]
                    
                    # Find captured variables
                    captured = self._find_captured_variables(ast_node, outer_func)
                    
                    if captured:
                        closure = Closure(
                            inner_function=func_name,
                            outer_function=outer_func,
                            captured_vars=captured,
                            tainted_captures=set(v for v in captured if v in self.tainted_vars),
                            location=f"{file_path}:{self._get_line(ast_node)}"
                        )
                        self.closures.append(closure)
                        
                function_stack.append(func_name)
        
        # Clear stack
        function_stack.clear()
    
    def _analyze_react_state(self, node: ASTNode, file_path: str):
        """
        Analyze React state management for taint tracking.
        
        Example:
        const [userInput, setUserInput] = useState('');
        // ... later
        setUserInput(location.search); // User-controlled state
        // ... in render
        <div dangerouslySetInnerHTML={{__html: userInput}} />
        """
        for ast_node in self.parser.walk(node):
            node_text = self._get_node_text(ast_node)
            
            # Pattern 1: useState hook
            if 'useState(' in node_text:
                state_info = self._extract_use_state_info(ast_node)
                if state_info:
                    react_state = ReactStateFlow(
                        state_var=state_info['state_var'],
                        setter_function=state_info['setter'],
                        tainted_by_user_input=False
                    )
                    self.react_states[state_info['state_var']] = react_state
                    
            # Pattern 2: setState calls with tainted data
            for state_var, react_state in self.react_states.items():
                if react_state.setter_function in node_text:
                    # Check if setting tainted data
                    if self._is_state_set_with_tainted_data(ast_node):
                        react_state.tainted_by_user_input = True
                        
                        # Register as state change in model
                        state_change = StateChange(
                            change_type=StateChangeType.REACT_STATE,
                            location=f"{file_path}:{self._get_line(ast_node)}",
                            target=state_var,
                            is_user_controlled=True
                        )
                        self.model.add_state_change(state_change)
                        
    def _build_semantic_flows(self, node: ASTNode, file_path: str):
        """
        Build complete data flows by connecting sources to sinks through
        various propagation mechanisms (direct, async, events, state).
        """
        # For each sink, find all possible taint sources that reach it
        for sink in self.model.sinks:
            # Strategy 1: Direct variable flow
            self._trace_direct_flows_to_sink(sink, file_path)
            
            # Strategy 2: Async flows through promises
            self._trace_promise_flows_to_sink(sink, file_path)
            
            # Strategy 3: Event-driven flows
            self._trace_event_flows_to_sink(sink, file_path)
            
            # Strategy 4: State-based flows
            self._trace_state_flows_to_sink(sink, file_path)
            
    def _trace_direct_flows_to_sink(self, sink: DataSink, file_path: str):
        """Trace direct variable assignments from source to sink"""
        # Get variables used in sink
        sink_vars = self._extract_variables_used_at(sink.location)
        
        # Check if any are tainted
        for var in sink_vars:
            if var in self.tainted_vars and var not in self.sanitized_vars:
                # Find the source that tainted this variable
                for source in self.model.sources:
                    if source.variable_name == var:
                        flow = DataFlow(
                            source=source,
                            sink=sink,
                            flow_type=FlowType.DIRECT,
                            path=[var]
                        )
                        self.model.add_flow(flow)
                        
    def _trace_promise_flows_to_sink(self, sink: DataSink, file_path: str):
        """Trace flows through promise chains"""
        # Check if sink is inside a promise callback
        for promise_var, promise in self.promise_chains.items():
            if promise.tainted:
                # Check if sink uses data from this promise
                sink_vars = self._extract_variables_used_at(sink.location)
                
                # Promise data flows through then() callbacks
                for callback in promise.then_callbacks:
                    if any(callback in str(v) for v in sink_vars):
                        # Create async flow from promise source to sink
                        source = DataSource(
                            type='promise_result',
                            location=promise.source_location,
                            variable_name=promise_var
                        )
                        
                        flow = DataFlow(
                            source=source,
                            sink=sink,
                            flow_type=FlowType.PROMISE_CHAIN,
                            path=[promise_var] + promise.then_callbacks,
                            transformations=promise.data_transforms
                        )
                        self.model.add_flow(flow)
                        
    def _trace_event_flows_to_sink(self, sink: DataSink, file_path: str):
        """Trace flows through event listeners"""
        # Check if sink is in an event handler
        for event_listener in self.event_listeners:
            if event_listener.handler_function in sink.location:
                # Event data flows to this sink
                for event in self.model.events:
                    if event.handler == event_listener.handler_function:
                        for source in event.data_sources:
                            flow = DataFlow(
                                source=source,
                                sink=sink,
                                flow_type=FlowType.EVENT_DRIVEN,
                                path=[event_listener.handler_function]
                            )
                            self.model.add_flow(flow)
                            
    def _trace_state_flows_to_sink(self, sink: DataSink, file_path: str):
        """Trace flows through state management (React, Vue, etc.)"""
        sink_vars = self._extract_variables_used_at(sink.location)
        
        # Check if sink uses tainted state
        for state_var, state_flow in self.react_states.items():
            if state_flow.tainted_by_user_input and state_var in sink_vars:
                # Create flow from state setter to sink
                source = DataSource(
                    type='react_state',
                    location=sink.location,  # Approximate
                    variable_name=state_var
                )
                
                flow = DataFlow(
                    source=source,
                    sink=sink,
                    flow_type=FlowType.STATE_MUTATION,
                    path=[state_var, state_flow.setter_function]
                )
                self.model.add_flow(flow)
                
    def _detect_async_vulnerabilities(self):
        """Detect vulnerability patterns specific to async code"""
        vulns = self.model.analyze_async_vulnerability_patterns()
        logger.info(f"Found {len(vulns)} async-specific vulnerabilities")
        
    def _detect_event_based_vulnerabilities(self):
        """Detect vulnerabilities in event-driven code"""
        # Already covered by model's event analysis
        pass
        
    def _detect_closure_vulnerabilities(self):
        """Detect vulnerabilities from tainted closures"""
        for closure in self.closures:
            if closure.tainted_captures:
                logger.warning(f"Closure {closure.inner_function} captures tainted variables: {closure.tainted_captures}")
                
    # ===== Helper methods =====
    
    def _get_node_text(self, node: ASTNode) -> str:
        """Extract text from AST node"""
        if hasattr(node, 'text'):
            text = node.text
            if isinstance(text, bytes):
                return text.decode('utf-8', errors='ignore')
            return str(text)
        return ''
        
    def _get_line(self, node: ASTNode) -> int:
        """Get line number from AST node"""
        if hasattr(node, 'start_point'):
            return node.start_point[0] + 1
        return 0
        
    def _extract_assigned_variable(self, node: ASTNode) -> Optional[str]:
        """Extract variable name being assigned to"""
        # Look for patterns like: const x = ..., let y = ..., var z = ...
        node_text = self._get_node_text(node)
        
        import re
        patterns = [
            r'(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=',
            r'([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, node_text)
            if match:
                return match.group(1)
        return None
        
    def _extract_variables_used_at(self, location: str) -> List[str]:
        """Extract variables used at a specific location"""
        variables = []
        
        # Parse the location to find variable references
        try:
            # Split location into potential lines if it's a range
            if ':' in location:
                file_path, line_info = location.rsplit(':', 1)
                if '-' in line_info:
                    start_line, end_line = map(int, line_info.split('-'))
                else:
                    start_line = end_line = int(line_info)
            else:
                # Single line context
                start_line = end_line = 1
            
            # Extract code at location
            if hasattr(self, 'source_code') and self.source_code:
                lines = self.source_code.split('\n')
                # Extract relevant lines (1-indexed to 0-indexed)
                relevant_code = '\n'.join(lines[max(0, start_line-1):min(len(lines), end_line)])
                
                # Use regex to find JavaScript identifiers
                import re
                # Match JavaScript identifiers (variable names)
                identifier_pattern = r'\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b'
                identifiers = re.findall(identifier_pattern, relevant_code)
                
                # Filter out keywords and known non-variables
                js_keywords = {'if', 'else', 'for', 'while', 'function', 'const', 'let', 'var', 
                              'return', 'new', 'this', 'typeof', 'instanceof', 'in', 'of',
                              'true', 'false', 'null', 'undefined'}
                variables = [v for v in identifiers if v not in js_keywords]
                
                # Remove duplicates while preserving order
                seen = set()
                variables = [v for v in variables if not (v in seen or seen.add(v))]
        except Exception as e:
            logger.debug(f"Error extracting variables at location {location}: {e}")
        
        return variables
        
    def _is_fetch_url_tainted(self, node: ASTNode) -> bool:
        """Check if fetch URL comes from tainted source"""
        node_text = self._get_node_text(node)
        # Check if fetch uses a tainted variable
        for tainted_var in self.tainted_vars:
            if tainted_var in node_text:
                return True
        return False
        
    def _track_promise_callback(self, node: ASTNode, callback_type: str, file_path: str):
        """Track promise .then() or .catch() callbacks"""
        # Extract which promise this is chained to
        # This is simplified - real implementation would parse the chain
        pass
        
    def _extract_event_listener_info(self, node: ASTNode) -> Optional[Dict[str, str]]:
        """Extract event type and handler from addEventListener call"""
        node_text = self._get_node_text(node)
        
        import re
        
        # Pattern 1: addEventListener('message', handlerFunc)
        match = re.search(r"addEventListener\s*\(\s*['\"](\w+)['\"]\s*,\s*(\w+)", node_text)
        if match:
            return {
                'type': match.group(1),
                'handler': match.group(2),
                'param': 'event'  # Default param name
            }
        
        # Pattern 2: addEventListener('message', (event) => {...})
        match = re.search(r"addEventListener\s*\(\s*['\"](\w+)['\"]\s*,\s*\(([a-zA-Z_$][a-zA-Z0-9_$]*)\)\s*=>", node_text)
        if match:
            return {
                'type': match.group(1),
                'handler': f'inline_arrow_{match.group(1)}',
                'param': match.group(2)  # Actual event parameter name
            }
        
        # Pattern 3: addEventListener('message', function(event) {...})
        match = re.search(r"addEventListener\s*\(\s*['\"](\w+)['\"]\s*,\s*function\s*\(([a-zA-Z_$][a-zA-Z0-9_$]*)\)", node_text)
        if match:
            return {
                'type': match.group(1),
                'handler': f'inline_func_{match.group(1)}',
                'param': match.group(2)
            }
        
        # Pattern 4: addEventListener('message', e => {...}) - single param no parens
        match = re.search(r"addEventListener\s*\(\s*['\"](\w+)['\"]\s*,\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=>", node_text)
        if match:
            return {
                'type': match.group(1),
                'handler': f'inline_arrow_{match.group(1)}',
                'param': match.group(2)
            }
        
        return None
        
    def _map_event_type(self, event_type_str: str) -> EventType:
        """Map string event type to EventType enum"""
        mapping = {
            'message': EventType.MESSAGE,
            'storage': EventType.STORAGE,
            'click': EventType.USER_INTERACTION,
            'submit': EventType.USER_INTERACTION,
        }
        return mapping.get(event_type_str, EventType.CUSTOM)
        
    def _get_function_name(self, node: ASTNode) -> str:
        """Extract function name from AST node"""
        # Simplified
        return 'anonymous'
        
    def _find_captured_variables(self, inner_func: ASTNode, outer_func: str) -> List[str]:
        """Find variables captured by closure"""
        captured = []
        
        try:
            # Get the text of the inner function
            inner_text = self._get_node_text(inner_func)
            if not inner_text:
                return []
            
            # Extract variables referenced in inner function
            import re
            identifier_pattern = r'\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b'
            inner_identifiers = set(re.findall(identifier_pattern, inner_text))
            
            # Extract variables declared inside the inner function
            declared_inside = set()
            for decl_pattern in [r'\bvar\s+([a-zA-Z_$][a-zA-Z0-9_$]*)',
                                r'\blet\s+([a-zA-Z_$][a-zA-Z0-9_$]*)',
                                r'\bconst\s+([a-zA-Z_$][a-zA-Z0-9_$]*)',
                                r'\bfunction\s+([a-zA-Z_$][a-zA-Z0-9_$]*)',
                                r'\(([a-zA-Z_$][a-zA-Z0-9_$,\s]*)\)\s*=>']:  # Arrow function params
                matches = re.findall(decl_pattern, inner_text)
                for match in matches:
                    # Handle comma-separated params
                    if ',' in match:
                        declared_inside.update(p.strip() for p in match.split(','))
                    else:
                        declared_inside.add(match)
            
            # Variables used but not declared = captured from outer scope
            js_keywords = {'if', 'else', 'for', 'while', 'function', 'const', 'let', 'var',
                          'return', 'new', 'this', 'typeof', 'instanceof', 'in', 'of',
                          'true', 'false', 'null', 'undefined', 'class', 'super', 'extends'}
            
            for identifier in inner_identifiers:
                if (identifier not in declared_inside and 
                    identifier not in js_keywords and
                    identifier not in ['console', 'window', 'document', 'Array', 'Object', 'String']):
                    captured.append(identifier)
            
            # Remove duplicates
            captured = list(dict.fromkeys(captured))
            
        except Exception as e:
            logger.debug(f"Error finding captured variables: {e}")
        
        return captured
        
    def _extract_use_state_info(self, node: ASTNode) -> Optional[Dict[str, str]]:
        """Extract state variable and setter from useState call"""
        node_text = self._get_node_text(node)
        
        import re
        # Pattern: const [state, setState] = useState(...)
        match = re.search(r'\[([a-zA-Z_$][a-zA-Z0-9_$]*)\s*,\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\]\s*=\s*useState', node_text)
        if match:
            return {
                'state_var': match.group(1),
                'setter': match.group(2)
            }
        return None
        
    def _is_state_set_with_tainted_data(self, node: ASTNode) -> bool:
        """Check if setState is called with tainted data"""
        node_text = self._get_node_text(node)
        # Check if any tainted variable is used in setState call
        for tainted_var in self.tainted_vars:
            if tainted_var in node_text:
                return True
        return False
