"""
Call Graph Visualization Export.

Generates Mermaid and DOT format visualizations of the call graph,
showing function relationships, taint flows, and vulnerability paths.
"""

import re
import logging
from typing import List, Dict, Set, Optional, Any
from pathlib import Path

logger = logging.getLogger(__name__)


class CallGraphVisualizer:
    """
    Exports call graph data to Mermaid and DOT formats.
    
    Usage:
        viz = CallGraphVisualizer()
        mermaid = viz.to_mermaid(call_graph, findings)
        dot = viz.to_dot(call_graph, findings)
        viz.save(mermaid, "call_graph.mmd")
    """
    
    def __init__(self):
        self._node_counter = 0
    
    def _safe_id(self, name: str) -> str:
        """Create a safe node ID from a function name."""
        self._node_counter += 1
        safe = re.sub(r'[^a-zA-Z0-9_]', '_', name)
        return f"{safe}_{self._node_counter}"
    
    def to_mermaid(
        self,
        call_graph: Any,
        findings: Optional[List[Any]] = None,
        max_nodes: int = 50,
    ) -> str:
        """
        Generate Mermaid flowchart from call graph.
        
        Args:
            call_graph: CallGraph object with functions and edges
            findings: Optional list of Findings to highlight vulnerable paths
            max_nodes: Maximum nodes to include (prevents unreadable graphs)
            
        Returns:
            Mermaid flowchart string
        """
        self._node_counter = 0
        lines = ["flowchart TD"]
        
        # Collect vulnerability locations for highlighting
        vuln_lines: Set[int] = set()
        if findings:
            for f in findings:
                if hasattr(f, 'location') and f.location:
                    vuln_lines.update(range(f.location.line_start, f.location.line_end + 1))
        
        # Build nodes and edges from call graph
        if not hasattr(call_graph, 'functions') or not call_graph.functions:
            lines.append("    empty[No functions found]")
            return '\n'.join(lines)
        
        node_ids: Dict[str, str] = {}
        edges_added: Set[str] = set()
        node_count = 0
        
        for func_name, func_info in call_graph.functions.items():
            if node_count >= max_nodes:
                break
            
            node_id = self._safe_id(func_name)
            node_ids[func_name] = node_id
            node_count += 1
            
            # Check if function contains vulnerable code
            is_vuln = False
            if hasattr(func_info, 'line_start') and func_info.line_start:
                func_range = set(range(func_info.line_start, getattr(func_info, 'line_end', func_info.line_start + 1) + 1))
                is_vuln = bool(func_range & vuln_lines)
            
            # Style vulnerable nodes differently
            display_name = func_name[:30]
            if is_vuln:
                lines.append(f"    {node_id}[\"⚠️ {display_name}\"]")
                lines.append(f"    style {node_id} fill:#ff6b6b,stroke:#c92a2a,color:#fff")
            else:
                lines.append(f"    {node_id}[\"{display_name}\"]")
        
        # Add edges (function calls)
        if hasattr(call_graph, 'edges'):
            for caller, callees in call_graph.edges.items():
                if caller not in node_ids:
                    continue
                for callee in callees:
                    if callee not in node_ids:
                        continue
                    edge_key = f"{caller}->{callee}"
                    if edge_key in edges_added:
                        continue
                    edges_added.add(edge_key)
                    lines.append(f"    {node_ids[caller]} --> {node_ids[callee]}")
        
        return '\n'.join(lines)
    
    def to_dot(
        self,
        call_graph: Any,
        findings: Optional[List[Any]] = None,
        max_nodes: int = 50,
    ) -> str:
        """
        Generate DOT (Graphviz) format from call graph.
        
        Returns:
            DOT language string
        """
        lines = [
            "digraph CallGraph {",
            '    rankdir=TB;',
            '    node [shape=box, style=filled, fillcolor="#e3f2fd", fontname="Arial"];',
            '    edge [color="#666"];',
        ]
        
        vuln_lines: Set[int] = set()
        if findings:
            for f in findings:
                if hasattr(f, 'location') and f.location:
                    vuln_lines.update(range(f.location.line_start, f.location.line_end + 1))
        
        if not hasattr(call_graph, 'functions') or not call_graph.functions:
            lines.append('    empty [label="No functions found"];')
            lines.append("}")
            return '\n'.join(lines)
        
        node_count = 0
        for func_name, func_info in call_graph.functions.items():
            if node_count >= max_nodes:
                break
            node_count += 1
            
            safe_name = func_name.replace('"', '\\"')
            
            is_vuln = False
            if hasattr(func_info, 'line_start') and func_info.line_start:
                func_range = set(range(func_info.line_start, getattr(func_info, 'line_end', func_info.line_start + 1) + 1))
                is_vuln = bool(func_range & vuln_lines)
            
            if is_vuln:
                lines.append(f'    "{safe_name}" [fillcolor="#ffcdd2", fontcolor="#c62828"];')
            else:
                lines.append(f'    "{safe_name}";')
        
        if hasattr(call_graph, 'edges'):
            for caller, callees in call_graph.edges.items():
                for callee in callees:
                    safe_caller = caller.replace('"', '\\"')
                    safe_callee = callee.replace('"', '\\"')
                    lines.append(f'    "{safe_caller}" -> "{safe_callee}";')
        
        lines.append("}")
        return '\n'.join(lines)
    
    def save(self, content: str, output_path: str):
        """Save visualization to file."""
        path = Path(output_path)
        path.write_text(content, encoding='utf-8')
        logger.info(f"Call graph saved to {path}")
