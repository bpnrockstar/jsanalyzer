"""
Program Behavior Model - Semantic Understanding of JavaScript Programs

This module moves beyond syntax-based pattern matching to model program BEHAVIOR:
- State changes over time
- Event flows
- Async operations
- Side effects
- Cross-component interactions

This is the foundation for "Claude-like" reasoning without LLMs.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional, Any, Tuple
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class StateChangeType(Enum):
    """Types of state mutations in the program"""
    VARIABLE_ASSIGNMENT = "variable_assignment"
    PROPERTY_MUTATION = "property_mutation"
    ARRAY_MUTATION = "array_mutation"
    DOM_MUTATION = "dom_mutation"
    STORAGE_WRITE = "storage_write"
    NETWORK_STATE = "network_state"
    REACT_STATE = "react_state"
    VUEX_COMMIT = "vuex_commit"
    REDUX_DISPATCH = "redux_dispatch"


class EventType(Enum):
    """Types of events in the program"""
    USER_INTERACTION = "user_interaction"
    NETWORK_RESPONSE = "network_response"
    TIMER = "timer"
    MESSAGE = "message"
    STORAGE = "storage"
    CUSTOM = "custom"
    PROMISE_RESOLUTION = "promise_resolution"


class FlowType(Enum):
    """Types of data flow"""
    DIRECT = "direct"
    ASYNC = "async"
    EVENT_DRIVEN = "event_driven"
    CALLBACK = "callback"
    PROMISE_CHAIN = "promise_chain"
    STATE_MUTATION = "state_mutation"


@dataclass
class DataSource:
    """Represents a source of potentially untrusted data"""
    type: str  # 'url_param', 'postMessage', 'localStorage', etc.
    location: str  # File + line
    variable_name: str
    confidence: float = 1.0
    context: Dict[str, Any] = field(default_factory=dict)
    
    def __hash__(self):
        return hash((self.type, self.location, self.variable_name))


@dataclass
class DataSink:
    """Represents a dangerous operation (sink)"""
    type: str  # 'eval', 'innerHTML', 'document.write', etc.
    location: str
    severity: str  # 'critical', 'high', 'medium', 'low'
    requires_sanitization: bool = True
    context: Dict[str, Any] = field(default_factory=dict)
    
    def __hash__(self):
        return hash((self.type, self.location, self.severity))


@dataclass
class DataFlow:
    """Represents data flowing from source to sink"""
    source: DataSource
    sink: DataSink
    flow_type: FlowType
    path: List[str]  # Intermediate variables/functions
    transformations: List[str] = field(default_factory=list)
    sanitizations: List[str] = field(default_factory=list)
    is_exploitable: bool = False
    confidence: float = 0.0
    
    def calculate_exploitability(self):
        """Calculate if this flow is actually exploitable"""
        # If sanitized, not exploitable
        if self.sanitizations:
            self.is_exploitable = False
            self.confidence = 0.1
            return
        
        # Check transformations - some break exploits
        safe_transforms = {'encodeURIComponent', 'parseInt', 'parseFloat', 'JSON.stringify'}
        if any(t in safe_transforms for t in self.transformations):
            self.is_exploitable = False
            self.confidence = 0.2
            return
        
        # Direct flow = high confidence
        if self.flow_type == FlowType.DIRECT and len(self.path) < 3:
            self.is_exploitable = True
            self.confidence = 0.9
            return
        
        # Async flows are harder to exploit but still possible
        if self.flow_type in [FlowType.ASYNC, FlowType.PROMISE_CHAIN]:
            self.is_exploitable = True
            self.confidence = 0.7
            return
        
        # Event-driven flows
        if self.flow_type == FlowType.EVENT_DRIVEN:
            self.is_exploitable = True
            self.confidence = 0.6
            return
        
        # Default: possibly exploitable
        self.is_exploitable = True
        self.confidence = 0.5


@dataclass
class StateChange:
    """Represents a state mutation in the program"""
    change_type: StateChangeType
    location: str
    target: str  # What is being mutated
    value_source: Optional[str] = None  # Where the value comes from
    is_user_controlled: bool = False
    happens_before: List[str] = field(default_factory=list)
    happens_after: List[str] = field(default_factory=list)


@dataclass
class Event:
    """Represents an event in the program"""
    event_type: EventType
    location: str
    handler: str  # Function name
    triggered_by: Optional[str] = None
    propagates_to: List[str] = field(default_factory=list)
    carries_data: bool = False
    data_sources: List[DataSource] = field(default_factory=list)


@dataclass
class SideEffect:
    """Represents a side effect (network call, DOM mutation, etc.)"""
    effect_type: str  # 'network_request', 'dom_write', 'storage_write'
    location: str
    triggers: List[str] = field(default_factory=list)  # What causes this
    affects: List[str] = field(default_factory=list)  # What this affects
    is_sensitive: bool = False


class ProgramBehaviorModel:
    """
    Models the BEHAVIOR of a JavaScript program, not just its syntax.
    
    This enables semantic reasoning similar to how an LLM would understand code,
    but using pure static analysis.
    """
    
    def __init__(self):
        self.sources: List[DataSource] = []
        self.sinks: List[DataSink] = []
        self.flows: List[DataFlow] = []
        self.state_changes: List[StateChange] = []
        self.events: List[Event] = []
        self.side_effects: List[SideEffect] = []
        
        # Index for fast lookup
        self._source_index: Dict[str, List[DataSource]] = {}
        self._sink_index: Dict[str, List[DataSink]] = {}
        self._variable_flows: Dict[str, List[DataFlow]] = {}
        
    def add_source(self, source: DataSource):
        """Register a data source"""
        self.sources.append(source)
        
        # Index by variable name
        if source.variable_name not in self._source_index:
            self._source_index[source.variable_name] = []
        self._source_index[source.variable_name].append(source)
        
    def add_sink(self, sink: DataSink):
        """Register a dangerous sink"""
        self.sinks.append(sink)
        
        # Index by type
        if sink.type not in self._sink_index:
            self._sink_index[sink.type] = []
        self._sink_index[sink.type].append(sink)
        
    def add_flow(self, flow: DataFlow):
        """Register a data flow from source to sink"""
        # Calculate exploitability
        flow.calculate_exploitability()
        
        self.flows.append(flow)
        
        # Index by variables in path
        for var in flow.path:
            if var not in self._variable_flows:
                self._variable_flows[var] = []
            self._variable_flows[var].append(flow)
            
    def add_state_change(self, state_change: StateChange):
        """Register a state mutation"""
        self.state_changes.append(state_change)
        
    def add_event(self, event: Event):
        """Register an event"""
        self.events.append(event)
        
    def add_side_effect(self, effect: SideEffect):
        """Register a side effect"""
        self.side_effects.append(effect)
        
    def get_exploitable_flows(self, min_confidence: float = 0.5) -> List[DataFlow]:
        """Get flows that are actually exploitable"""
        return [
            flow for flow in self.flows 
            if flow.is_exploitable and flow.confidence >= min_confidence
        ]
        
    def get_flows_through_variable(self, var_name: str) -> List[DataFlow]:
        """Get all flows that pass through a specific variable"""
        return self._variable_flows.get(var_name, [])
        
    def get_sources_by_type(self, source_type: str) -> List[DataSource]:
        """Get all sources of a specific type"""
        return [s for s in self.sources if s.type == source_type]
        
    def get_sinks_by_type(self, sink_type: str) -> List[DataSink]:
        """Get all sinks of a specific type"""
        return self._sink_index.get(sink_type, [])
        
    def find_state_dependencies(self, target: str) -> List[StateChange]:
        """Find all state changes affecting a target"""
        return [sc for sc in self.state_changes if sc.target == target]
        
    def find_event_chains(self, start_event: str) -> List[List[Event]]:
        """Find chains of events triggered by a starting event"""
        chains = []
        
        def build_chain(event: Event, current_chain: List[Event]):
            if not event.propagates_to:
                chains.append(current_chain + [event])
                return
                
            for next_event_handler in event.propagates_to:
                # Find events with this handler
                next_events = [e for e in self.events if e.handler == next_event_handler]
                for next_event in next_events:
                    if next_event not in current_chain:  # Prevent cycles
                        build_chain(next_event, current_chain + [event])
        
        # Find starting event
        start_events = [e for e in self.events if e.handler == start_event]
        for event in start_events:
            build_chain(event, [])
            
        return chains
        
    def analyze_async_vulnerability_patterns(self) -> List[Dict[str, Any]]:
        """
        Find vulnerability patterns specific to async code that traditional
        scanners miss.
        """
        vulnerabilities = []
        
        # Pattern 1: User data in setTimeout/setInterval callbacks
        for flow in self.flows:
            if flow.flow_type in [FlowType.ASYNC, FlowType.CALLBACK]:
                if 'setTimeout' in flow.path or 'setInterval' in flow.path:
                    if flow.is_exploitable:
                        vulnerabilities.append({
                            'type': 'async_injection',
                            'pattern': 'User data in timer callback',
                            'flow': flow,
                            'severity': 'high',
                            'confidence': flow.confidence * 0.9
                        })
        
        # Pattern 2: Promise chains leaking sensitive data
        promise_flows = [f for f in self.flows if f.flow_type == FlowType.PROMISE_CHAIN]
        for flow in promise_flows:
            if any('fetch' in p or 'axios' in p for p in flow.path):
                if flow.sink.type in ['postMessage', 'window.open', 'location.href']:
                    vulnerabilities.append({
                        'type': 'promise_data_leak',
                        'pattern': 'Promise result sent to external destination',
                        'flow': flow,
                        'severity': 'critical',
                        'confidence': 0.85
                    })
        
        # Pattern 3: Event handlers with tainted data
        for event in self.events:
            if event.carries_data and event.data_sources:
                # Check if event data flows to sinks
                for source in event.data_sources:
                    flows = self.get_flows_through_variable(source.variable_name)
                    for flow in flows:
                        if flow.is_exploitable:
                            vulnerabilities.append({
                                'type': 'event_driven_vulnerability',
                                'pattern': 'Event data flows to dangerous sink',
                                'event': event,
                                'flow': flow,
                                'severity': 'high',
                                'confidence': 0.75
                            })
        
        return vulnerabilities
        
    def analyze_state_based_vulnerabilities(self) -> List[Dict[str, Any]]:
        """
        Find vulnerabilities related to state management that require
        understanding state transitions.
        """
        vulnerabilities = []
        
        # Pattern 1: State mutations from user input
        user_controlled_states = [
            sc for sc in self.state_changes 
            if sc.is_user_controlled
        ]
        
        for state_change in user_controlled_states:
            # Check if this state is later used in sensitive operations
            if state_change.change_type == StateChangeType.REACT_STATE:
                vulnerabilities.append({
                    'type': 'state_injection',
                    'pattern': 'User-controlled React state',
                    'state_change': state_change,
                    'severity': 'medium',
                    'confidence': 0.6
                })
        
        # Pattern 2: Race conditions in state updates
        # Group state changes by target
        state_targets = {}
        for sc in self.state_changes:
            if sc.target not in state_targets:
                state_targets[sc.target] = []
            state_targets[sc.target].append(sc)
        
        for target, changes in state_targets.items():
            if len(changes) > 1:
                # Multiple writers = potential race condition
                vulnerabilities.append({
                    'type': 'state_race_condition',
                    'pattern': f'Multiple state updates to {target}',
                    'changes': changes,
                    'severity': 'medium',
                    'confidence': 0.5
                })
        
        return vulnerabilities
        
    def generate_behavior_summary(self) -> Dict[str, Any]:
        """
        Generate a high-level summary of program behavior.
        Similar to what an LLM would extract.
        """
        return {
            'data_sources': {
                'total': len(self.sources),
                'by_type': self._count_by_field(self.sources, 'type'),
                'high_risk': len([s for s in self.sources if s.type in ['postMessage', 'url_param', 'hash']])
            },
            'data_sinks': {
                'total': len(self.sinks),
                'by_type': self._count_by_field(self.sinks, 'type'),
                'critical': len([s for s in self.sinks if s.severity == 'critical'])
            },
            'data_flows': {
                'total': len(self.flows),
                'exploitable': len(self.get_exploitable_flows()),
                'by_flow_type': self._count_by_field(self.flows, 'flow_type'),
                'sanitized': len([f for f in self.flows if f.sanitizations])
            },
            'state_management': {
                'total_mutations': len(self.state_changes),
                'by_type': self._count_by_field(self.state_changes, 'change_type'),
                'user_controlled': len([sc for sc in self.state_changes if sc.is_user_controlled])
            },
            'event_system': {
                'total_events': len(self.events),
                'by_type': self._count_by_field(self.events, 'event_type'),
                'data_carrying': len([e for e in self.events if e.carries_data])
            },
            'side_effects': {
                'total': len(self.side_effects),
                'sensitive': len([se for se in self.side_effects if se.is_sensitive])
            }
        }
        
    def _count_by_field(self, items: List, field: str) -> Dict[str, int]:
        """Helper to count items by a field value"""
        counts = {}
        for item in items:
            value = getattr(item, field)
            if isinstance(value, Enum):
                value = value.value
            counts[str(value)] = counts.get(str(value), 0) + 1
        return counts
        
    def to_dict(self) -> Dict[str, Any]:
        """Export model to dictionary for analysis/debugging"""
        return {
            'sources': [vars(s) for s in self.sources],
            'sinks': [vars(s) for s in self.sinks],
            'flows': len(self.flows),
            'exploitable_flows': len(self.get_exploitable_flows()),
            'state_changes': len(self.state_changes),
            'events': len(self.events),
            'side_effects': len(self.side_effects),
            'summary': self.generate_behavior_summary()
        }
