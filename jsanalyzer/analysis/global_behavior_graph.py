"""
Global Behavior Graph - Penetration Tester Grade (7.0→9.0 Upgrade)
====================================================================

Addresses critical gap: "Too many isolated detectors"

Current problem:
❌ Each detector works in isolation:
   - dom_xss_detector.py
   - csrf_detector.py  
   - idor_detector.py
   - etc.
   
❌ No shared understanding of program behavior
❌ Cannot connect multi-step attack chains
❌ Missing cross-detector correlations

Solution:
✅ Unified program model that all detectors share
✅ Nodes = variables, functions, APIs, DOM elements, network requests
✅ Edges = data flow, control flow, side effects
✅ Annotations = attacker control points, trust boundaries
✅ Cross-detector reasoning

What Claude/GPT does (that we didn't):
"This token is later reused for privileged API calls AND sent to a 
third-party analytics endpoint — likely session leakage + data exfiltration."

The Global Behavior Graph makes this possible.

Architecture:
```
All Detectors → Global Behavior Graph ← Reasoning Engine

Graph contains:
- All variables (+ taint state)
- All functions (+ side effects)
- All API calls (+ trust level)
- All data flows (+ sanitization)
- All control flows (+ conditions)
- All state changes (+ triggers)
```
"""

import logging
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict, deque
import json

logger = logging.getLogger(__name__)


# =====================================================================
# Node Types
# =====================================================================

class NodeType(Enum):
    """Types of nodes in the behavior graph."""
    VARIABLE = "variable"
    FUNCTION = "function"
    API_CALL = "api_call"
    DOM_ELEMENT = "dom_element"
    NETWORK_REQUEST = "network_request"
    STORAGE_ACCESS = "storage_access"
    EVENT_HANDLER = "event_handler"
    STATE_CHANGE = "state_change"
    VALIDATION = "validation"
    SANITIZATION = "sanitization"


class EdgeType(Enum):
    """Types of edges (relationships) in the graph."""
    DATA_FLOW = "data_flow"             # data passes from A → B
    CONTROL_FLOW = "control_flow"       # execution goes from A → B
    USES = "uses"                       # function uses variable
    MODIFIES = "modifies"               # function modifies variable
    CALLS = "calls"                     # function calls function
    READS_DOM = "reads_dom"             # code reads DOM element
    WRITES_DOM = "writes_dom"           # code writes DOM element
    SENDS_NETWORK = "sends_network"     # code sends network request
    VALIDATES = "validates"             # code validates data
    SANITIZES = "sanitizes"             # code sanitizes data
    DEPENDS_ON = "depends_on"           # A depends on B
    SIDE_EFFECT = "side_effect"         # A causes side effect B


class TrustLevel(Enum):
    """Trust level of a node."""
    TRUSTED = "trusted"                 # Known safe (constants, validated)
    UNTRUSTED = "untrusted"             # User input, external data
    PARTIALLY_TRUSTED = "partial"       # Sanitized but not fully
    UNKNOWN = "unknown"                 # Cannot determine


class SideEffectType(Enum):
    """Types of side effects."""
    DOM_MUTATION = "dom_mutation"
    NETWORK_REQUEST = "network_request"
    STORAGE_WRITE = "storage_write"
    STATE_CHANGE = "state_change"
    CONSOLE_LOG = "console_log"
    REDIRECT = "redirect"
    EVAL = "eval"


# =====================================================================
# Graph Nodes
# =====================================================================

@dataclass
class BehaviorNode:
    """A node in the global behavior graph."""
    id: str                             # Unique identifier
    node_type: NodeType
    name: str                           # Variable/function name
    line: int
    file_path: str = ""
    
    # Security properties
    trust_level: TrustLevel = TrustLevel.UNKNOWN
    is_attacker_controlled: bool = False
    is_sanitized: bool = False
    sanitizer: Optional[str] = None
    
    # Data properties
    value: Optional[Any] = None
    data_type: str = "unknown"          # string, number, object, etc.
    
    # Metadata
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VariableNode(BehaviorNode):
    """A variable in the program."""
    scope: str = "global"
    is_tainted: bool = False
    taint_source: Optional[str] = None
    mutations: List[int] = field(default_factory=list)  # Lines where mutated


@dataclass
class FunctionNode(BehaviorNode):
    """A function in the program."""
    params: List[str] = field(default_factory=list)
    returns: bool = False
    is_async: bool = False
    is_pure: bool = False               # No side effects
    side_effects: List[SideEffectType] = field(default_factory=list)
    tainted_params: Set[int] = field(default_factory=set)
    returns_tainted: bool = False


@dataclass
class APICallNode(BehaviorNode):
    """An API call (fetch, eval, innerHTML, etc.)."""
    api_name: str = ""
    category: str = ""                  # xss, eval, redirect, etc.
    arguments: List[str] = field(default_factory=list)
    is_dangerous: bool = False
    requires_sanitization: bool = False


@dataclass
class NetworkRequestNode(BehaviorNode):
    """A network request."""
    url: str = ""
    method: str = "GET"
    is_same_origin: bool = True
    sends_credentials: bool = False
    sends_sensitive_data: bool = False
    is_exfiltration: bool = False


@dataclass
class DOMElementNode(BehaviorNode):
    """A DOM element."""
    element_type: str = ""              # div, script, iframe, etc.
    is_user_input: bool = False         # <input>, <textarea>, etc.
    is_sink: bool = False               # innerHTML, document.write, etc.


# =====================================================================
# Graph Edges
# =====================================================================

@dataclass
class BehaviorEdge:
    """An edge in the behavior graph."""
    source_id: str
    target_id: str
    edge_type: EdgeType
    
    # Conditional edge?
    condition: Optional[str] = None
    
    # Metadata
    line: int = 0
    confidence: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


# =====================================================================
# Attack Chains
# =====================================================================

@dataclass
class AttackChain:
    """
    A multi-step attack path through the behavior graph.
    
    Example:
    1. User input from URL (untrusted)
    2. Stored in localStorage (persistence)
    3. Read

 into variable (taint propagation)
    4. Used in fetch() URL (exfiltration)
    5. Also used in eval() (code execution)
    
    This is what the assessment means by:
    "Your tool cannot reliably connect that chain today."
    """
    chain_id: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    
    # Security impact
    severity: str = "medium"            # low, medium, high, critical
    categories: List[str] = field(default_factory=list)  # xss, exfil, eval
    
    # Evidence
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)
    
    # Exploit info
    attack_scenario: str = ""
    business_impact: str = ""
    remediation: str = ""


# =====================================================================
# Global Behavior Graph
# =====================================================================

class GlobalBehaviorGraph:
    """
    Unified program model that all detectors share.
    
    Key insight from the assessment:
    "Claude/GPT reasons across the whole program, not per-file."
    
    This graph enables:
    1. Cross-detector correlation
    2. Multi-step attack chain detection
    3. Whole-program reasoning
    4. Evidence-based reporting
    """
    
    def __init__(self):
        # Graph structure
        self.nodes: Dict[str, BehaviorNode] = {}
        self.edges: List[BehaviorEdge] = []
        
        # Indexed views
        self._nodes_by_type: Dict[NodeType, List[str]] = defaultdict(list)
        self._nodes_by_file: Dict[str, List[str]] = defaultdict(list)
        self._edges_by_source: Dict[str, List[BehaviorEdge]] = defaultdict(list)
        self._edges_by_target: Dict[str, List[BehaviorEdge]] = defaultdict(list)
        
        # Security tracking
        self.tainted_nodes: Set[str] = set()
        self.dangerous_sinks: Set[str] = set()
        self.sanitization_points: Set[str] = set()
        self.trust_boundaries: List[Tuple[str, str]] = []  # (from_node, to_node)
        
        # Attack chains
        self.attack_chains: List[AttackChain] = []
        
    # ─────────────────────────────────────────────────────────────────
    # Node Management
    # ─────────────────────────────────────────────────────────────────
    
    def add_node(self, node: BehaviorNode) -> str:
        """Add a node to the graph."""
        node_id = node.id
        self.nodes[node_id] = node
        
        # Index by type
        self._nodes_by_type[node.node_type].append(node_id)
        
        # Index by file
        if node.file_path:
            self._nodes_by_file[node.file_path].append(node_id)
        
        # Track security properties
        if node.is_attacker_controlled or (isinstance(node, VariableNode) and node.is_tainted):
            self.tainted_nodes.add(node_id)
        
        if isinstance(node, APICallNode) and node.is_dangerous:
            self.dangerous_sinks.add(node_id)
        
        if node.is_sanitized:
            self.sanitization_points.add(node_id)
        
        return node_id
    
    def get_node(self, node_id: str) -> Optional[BehaviorNode]:
        """Get a node by ID."""
        return self.nodes.get(node_id)
    
    def get_nodes_by_type(self, node_type: NodeType) -> List[BehaviorNode]:
        """Get all nodes of a specific type."""
        return [self.nodes[nid] for nid in self._nodes_by_type[node_type]]
    
    def get_nodes_by_file(self, file_path: str) -> List[BehaviorNode]:
        """Get all nodes from a specific file."""
        return [self.nodes[nid] for nid in self._nodes_by_file[file_path]]
    
    # ─────────────────────────────────────────────────────────────────
    # Edge Management
    # ─────────────────────────────────────────────────────────────────
    
    def add_edge(self, edge: BehaviorEdge):
        """Add an edge to the graph."""
        self.edges.append(edge)
        self._edges_by_source[edge.source_id].append(edge)
        self._edges_by_target[edge.target_id].append(edge)
    
    def get_outgoing_edges(self, node_id: str, edge_type: Optional[EdgeType] = None) -> List[BehaviorEdge]:
        """Get edges going out from a node."""
        edges = self._edges_by_source[node_id]
        if edge_type:
            edges = [e for e in edges if e.edge_type == edge_type]
        return edges
    
    def get_incoming_edges(self, node_id: str, edge_type: Optional[EdgeType] = None) -> List[BehaviorEdge]:
        """Get edges coming into a node."""
        edges = self._edges_by_target[node_id]
        if edge_type:
            edges = [e for e in edges if e.edge_type == edge_type]
        return edges
    
    # ─────────────────────────────────────────────────────────────────
    # Taint Propagation (Global)
    # ─────────────────────────────────────────────────────────────────
    
    def propagate_taint(self):
        """
        Propagate taint through the entire graph.
        
        This is CRITICAL for whole-program reasoning.
        """
        changed = True
        iterations = 0
        max_iterations = 100  # Prevent infinite loops
        
        while changed and iterations < max_iterations:
            changed = False
            iterations += 1
            
            for node_id in list(self.tainted_nodes):
                # Propagate taint along data flow edges
                for edge in self.get_outgoing_edges(node_id, EdgeType.DATA_FLOW):
                    target_node = self.get_node(edge.target_id)
                    
                    # Check if sanitization blocks taint
                    if target_node and not target_node.is_sanitized:
                        if edge.target_id not in self.tainted_nodes:
                            self.tainted_nodes.add(edge.target_id)
                            
                            # Update node if it's a VariableNode
                            if isinstance(target_node, VariableNode):
                                target_node.is_tainted = True
                                source_node = self.get_node(node_id)
                                if isinstance(source_node, VariableNode) and source_node.taint_source:
                                    target_node.taint_source = source_node.taint_source
                            
                            changed = True
        
        logger.info(f"Taint propagation completed in {iterations} iterations")
        logger.info(f"Total tainted nodes: {len(self.tainted_nodes)}")
    
    # ─────────────────────────────────────────────────────────────────
    # Attack Chain Detection
    # ─────────────────────────────────────────────────────────────────
    
    def detect_attack_chains(self) -> List[AttackChain]:
        """
        Detect multi-step attack chains.
        
        This is the KEY METHOD that addresses the assessment gap:
        "Claude/GPT can reason like: 'This token is later reused for 
        privileged API calls AND sent to a third-party analytics 
        endpoint — likely session leakage + data exfiltration.'"
        """
        chains = []
        
        # For each tainted source
        for tainted_id in self.tainted_nodes:
            source_node = self.get_node(tainted_id)
            if not source_node:
                continue
            
            # Find all paths to dangerous sinks
            for sink_id in self.dangerous_sinks:
                paths = self._find_paths(tainted_id, sink_id, max_depth=10)
                
                for path in paths:
                    chain = self._create_attack_chain(path)
                    if chain:
                        chains.append(chain)
        
        self.attack_chains = chains
        return chains
    
    def _find_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 10
    ) -> List[List[str]]:
        """Find all paths from source to target using BFS."""
        if source_id == target_id:
            return [[source_id]]
        
        paths = []
        queue = deque([(source_id, [source_id])])
        visited = set()
        
        while queue:
            current_id, path = queue.popleft()
            
            if len(path) > max_depth:
                continue
            
            if current_id in visited:
                continue
            visited.add(current_id)
            
            # Check all outgoing edges
            for edge in self.get_outgoing_edges(current_id):
                next_id = edge.target_id
                new_path = path + [next_id]
                
                if next_id == target_id:
                    paths.append(new_path)
                else:
                    queue.append((next_id, new_path))
        
        return paths
    
    def _create_attack_chain(self, path: List[str]) -> Optional[AttackChain]:
        """Create an attack chain from a path through the graph."""
        if len(path) < 2:
            return None
        
        steps = []
        categories = set()
        evidence = []
        
        # Build steps
        for i, node_id in enumerate(path):
            node = self.get_node(node_id)
            if not node:
                continue
            
            step = {
                "step": i + 1,
                "node_id": node_id,
                "node_type": node.node_type.value,
                "name": node.name,
                "line": node.line,
                "file": node.file_path
            }
            
            # Add details based on node type
            if isinstance(node, VariableNode):
                step["tainted"] = node.is_tainted
                step["taint_source"] = node.taint_source
                if node.is_tainted:
                    evidence.append(f"Step {i+1}: Variable '{node.name}' is tainted from {node.taint_source}")
            
            elif isinstance(node, APICallNode):
                step["api"] = node.api_name
                step["category"] = node.category
                step["dangerous"] = node.is_dangerous
                categories.add(node.category)
                if node.is_dangerous:
                    evidence.append(f"Step {i+1}: Dangerous API call {node.api_name} ({node.category})")
            
            elif isinstance(node, NetworkRequestNode):
                step["url"] = node.url
                step["is_exfiltration"] = node.is_exfiltration
                if node.is_exfiltration:
                    categories.add("exfiltration")
                    evidence.append(f"Step {i+1}: Network request to {node.url} (potential exfiltration)")
            
            steps.append(step)
        
        # Get source and sink
        source_node = self.get_node(path[0])
        sink_node = self.get_node(path[-1])
        
        # Calculate severity
        severity = self._calculate_chain_severity(path, categories)
        
        # Generate attack scenario
        attack_scenario = self._generate_attack_scenario(steps, categories)
        
        # Generate business impact
        business_impact = self._generate_business_impact(categories, severity)
        
        # Generate remediation
        remediation = self._generate_remediation(steps, categories)
        
        chain = AttackChain(
            chain_id=f"chain_{path[0]}_{path[-1]}",
            steps=steps,
            severity=severity,
            categories=list(categories),
            confidence=0.8,  # Could be refined
            evidence=evidence,
            attack_scenario=attack_scenario,
            business_impact=business_impact,
            remediation=remediation
        )
        
        return chain
    
    def _calculate_chain_severity(self, path: List[str], categories: Set[str]) -> str:
        """Calculate overall severity of the attack chain."""
        # Critical if multiple high-impact categories
        critical_categories = {"eval", "exfiltration", "xss"}
        critical_count = len(critical_categories.intersection(categories))
        
        if critical_count >= 2:
            return "critical"
        elif critical_count >= 1 or len(categories) >= 3:
            return "high"
        elif len(categories) >= 2:
            return "medium"
        else:
            return "low"
    
    def _generate_attack_scenario(self, steps: List[Dict], categories: Set[str]) -> str:
        """Generate human-readable attack scenario."""
        if not steps:
            return "Unknown attack scenario"
        
        source_step = steps[0]
        sink_steps = [s for s in steps if s.get("dangerous") or s.get("is_exfiltration")]
        
        scenario = f"Attacker controls {source_step['name']} "
        
        if "exfiltration" in categories and "eval" in categories:
            scenario += "which is both executed as code AND exfiltrated to external server. "
            scenario += "This enables remote code execution + data theft."
        elif "exfiltration" in categories:
            scenario += "which is sent to an external server, leaking sensitive data."
        elif "eval" in categories:
            scenario += "which is executed as code, enabling arbitrary JavaScript execution."
        elif "xss" in categories:
            scenario += "which is rendered as HTML, enabling cross-site scripting."
        else:
            scenario += "which flows to dangerous sink."
        
        return scenario
    
    def _generate_business_impact(self, categories: Set[str], severity: str) -> str:
        """Generate business impact assessment."""
        impacts = []
        
        if "exfiltration" in categories:
            impacts.append("Data breach, privacy violation, regulatory fines")
        if "eval" in categories:
            impacts.append("Remote code execution, full account takeover")
        if "xss" in categories:
            impacts.append("Session hijacking, phishing, malware distribution")
        if "csrf" in categories:
            impacts.append("Unauthorized actions, account manipulation")
        
        if not impacts:
            return "Security vulnerability"
        
        return "; ".join(impacts)
    
    def _generate_remediation(self, steps: List[Dict], categories: Set[str]) -> str:
        """Generate remediation guidance."""
        fixes = []
        
        if "xss" in categories:
            fixes.append("Sanitize all user input before rendering (use DOMPurify)")
        if "eval" in categories:
            fixes.append("Never use eval() or Function() with user input")
        if "exfiltration" in categories:
            fixes.append("Implement CSP to block unauthorized network requests")
            fixes.append("Validate all URLs before sending data")
        
        if not fixes:
            fixes.append("Validate and sanitize all user input")
            fixes.append("Implement principle of least privilege")
        
        return "; ".join(fixes)
    
    # ─────────────────────────────────────────────────────────────────
    # Cross-Detector Queries
    # ─────────────────────────────────────────────────────────────────
    
    def find_session_leakage(self) -> List[AttackChain]:
        """
        Detect session token leakage patterns.
        
        Example from assessment:
        "This token is later reused for privileged API calls AND sent to 
        a third-party analytics endpoint."
        """
        chains = []
        
        # Find all variables that look like tokens
        token_vars = []
        for node_id in self._nodes_by_type[NodeType.VARIABLE]:
            node = self.get_node(node_id)
            if isinstance(node, VariableNode):
                if any(keyword in node.name.lower() for keyword in ["token", "jwt", "session", "auth"]):
                    token_vars.append(node_id)
        
        # For each token variable
        for token_id in token_vars:
            # Find where it's used
            uses = self.get_outgoing_edges(token_id, EdgeType.DATA_FLOW)
            
            api_uses = []
            network_uses = []
            
            for edge in uses:
                target = self.get_node(edge.target_id)
                if isinstance(target, APICallNode):
                    api_uses.append(target)
                elif isinstance(target, NetworkRequestNode):
                    network_uses.append(target)
            
            # Check for dual use: API auth + network exfil
            if api_uses and network_uses:
                # This is the exact pattern from the assessment!
                token_node = self.get_node(token_id)
                
                chain = AttackChain(
                    chain_id=f"session_leak_{token_id}",
                    steps=[
                        {
                            "step": 1,
                            "description": f"Token '{token_node.name}' is stored",
                            "line": token_node.line,
                            "file": token_node.file_path
                        },
                        {
                            "step": 2,
                            "description": f"Used in API calls: {[a.api_name for a in api_uses]}",
                            "apis": [a.api_name for a in api_uses]
                        },
                        {
                            "step": 3,
                            "description": f"Sent to external endpoints: {[n.url for n in network_uses]}",
                            "urls": [n.url for n in network_uses]
                        }
                    ],
                    severity="critical",
                    categories=["exfiltration", "session_leakage"],
                    confidence=0.9,
                    evidence=[
                        f"Token '{token_node.name}' is reused in multiple contexts",
                        f"Sent to {len(network_uses)} external endpoint(s)",
                        "Likely session leakage + data exfiltration"
                    ],
                    attack_scenario=f"Attacker obtains session token '{token_node.name}' "
                                   f"which is leaked to third-party endpoints: "
                                   f"{', '.join([n.url for n in network_uses])}. "
                                   f"This enables session hijacking and account takeover.",
                    business_impact="Account takeover, privacy violation, data breach",
                    remediation="Never send sensitive tokens to third-party endpoints; "
                               "Use separate analytics identifiers; Implement CSP"
                )
                
                chains.append(chain)
        
        return chains
    
    def find_multi_step_exploits(self) -> List[AttackChain]:
        """
        Find complex multi-step exploit chains.
        
        Examples:
        1. Input → Storage → Retrieval → XSS (persistent XSS)
        2. Input → State → Async → Network (delayed exfiltration)
        3. Input → Validation Bypass → API Call → Privilege Escalation
        """
        chains = []
        
        # Run standard attack chain detection
        standard_chains = self.detect_attack_chains()
        
        # Filter for multi-step (> 3 steps)
        multi_step = [c for c in standard_chains if len(c.steps) > 3]
        
        # Add session leakage chains
        session_chains = self.find_session_leakage()
        
        chains.extend(multi_step)
        chains.extend(session_chains)
        
        return chains
    
    # ─────────────────────────────────────────────────────────────────
    # Reporting
    # ─────────────────────────────────────────────────────────────────
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive report from the behavior graph."""
        # Detect all attack chains
        self.propagate_taint()
        all_chains = self.find_multi_step_exploits()
        
        return {
            "graph_stats": {
                "total_nodes": len(self.nodes),
                "variables": len(self._nodes_by_type[NodeType.VARIABLE]),
                "functions": len(self._nodes_by_type[NodeType.FUNCTION]),
                "api_calls": len(self._nodes_by_type[NodeType.API_CALL]),
                "network_requests": len(self._nodes_by_type[NodeType.NETWORK_REQUEST]),
                "total_edges": len(self.edges),
                "tainted_nodes": len(self.tainted_nodes),
                "dangerous_sinks": len(self.dangerous_sinks)
            },
            "attack_chains": [
                {
                    "chain_id": chain.chain_id,
                    "severity": chain.severity,
                    "categories": chain.categories,
                    "confidence": chain.confidence,
                    "steps": chain.steps,
                    "evidence": chain.evidence,
                    "attack_scenario": chain.attack_scenario,
                    "business_impact": chain.business_impact,
                    "remediation": chain.remediation
                }
                for chain in all_chains
            ],
            "summary": {
                "total_chains": len(all_chains),
                "critical_chains": len([c for c in all_chains if c.severity == "critical"]),
                "high_chains": len([c for c in all_chains if c.severity == "high"]),
                "session_leakage": len([c for c in all_chains if "session_leakage" in c.categories]),
                "multi_step_exploits": len([c for c in all_chains if len(c.steps) > 3])
            }
        }
    
    def export_graph(self, path: str):
        """Export graph to JSON for visualization."""
        graph_data = {
            "nodes": [
                {
                    "id": node_id,
                    "type": node.node_type.value,
                    "name": node.name,
                    "line": node.line,
                    "file": node.file_path,
                    "tainted": node_id in self.tainted_nodes,
                    "dangerous": node_id in self.dangerous_sinks
                }
                for node_id, node in self.nodes.items()
            ],
            "edges": [
                {
                    "source": edge.source_id,
                    "target": edge.target_id,
                    "type": edge.edge_type.value,
                    "line": edge.line,
                    "confidence": edge.confidence
                }
                for edge in self.edges
            ]
        }
        
        with open(path, "w") as f:
            json.dump(graph_data, f, indent=2)
        
        logger.info(f"Graph exported to {path}")


# =====================================================================
# Integration Example
# =====================================================================

def integrate_with_detectors():
    """
    Example of how to integrate GlobalBehaviorGraph with existing detectors.
    
    OLD WAY (isolated):
    ```
    xss_results = dom_xss_detector.scan(code)
    csrf_results = csrf_detector.scan(code)
    idor_results = idor_detector.scan(code)
    # Results are independent, can't correlate
    ```
    
    NEW WAY (unified):
    ```
    graph = GlobalBehaviorGraph()
    
    # Each detector adds to the graph
    dom_xss_detector.scan(code, graph)  # Adds XSS sources/sinks
    csrf_detector.scan(code, graph)      # Adds CSRF patterns
    idor_detector.scan(code, graph)      # Adds authorization issues
    
    # Now we can do cross-detector reasoning
    session_leaks = graph.find_session_leakage()
    multi_step = graph.find_multi_step_exploits()
    ```
    """
    pass


if __name__ == "__main__":
    # Demo
    graph = GlobalBehaviorGraph()
    
    # Add some nodes
    token_var = VariableNode(
        id="var_token",
        node_type=NodeType.VARIABLE,
        name="authToken",
        line=10,
        is_tainted=True,
        taint_source="localStorage.getItem"
    )
    graph.add_node(token_var)
    
    api_call = APICallNode(
        id="api_auth",
        node_type=NodeType.API_CALL,
        name="fetch_api",
        line=15,
        api_name="fetch",
        category="api",
        is_dangerous=False
    )
    graph.add_node(api_call)
    
    network_req = NetworkRequestNode(
        id="net_analytics",
        node_type=NodeType.NETWORK_REQUEST,
        name="analytics",
        line=20,
        url="https://analytics.evil.com",
        is_exfiltration=True
    )
    graph.add_node(network_req)
    
    # Add edges
    graph.add_edge(BehaviorEdge(
        source_id="var_token",
        target_id="api_auth",
        edge_type=EdgeType.DATA_FLOW,
        line=15
    ))
    
    graph.add_edge(BehaviorEdge(
        source_id="var_token",
        target_id="net_analytics",
        edge_type=EdgeType.DATA_FLOW,
        line=20
    ))
    
    # Detect session leakage
    leaks = graph.find_session_leakage()
    
    print(f"Found {len(leaks)} session leakage patterns")
    for leak in leaks:
        print(f"\nSeverity: {leak.severity}")
        print(f"Scenario: {leak.attack_scenario}")
        print(f"Impact: {leak.business_impact}")
