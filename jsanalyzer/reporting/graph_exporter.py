"""
Graph Database Exporter for Neo4j.

Transforms JSAnalyzer findings and code analysis into a knowledge graph for:
- Visualizing data flow across the entire application
- Querying taint paths from sources to sinks
- Understanding code relationships (imports, calls, flows)

Schema:
    Nodes: File, Function, Variable, Finding
    Relationships: CALLS, IMPORTS, FLOWS_TO, CONTAINS, HAS_FINDING
"""

import json
import logging
import re
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

logger = logging.getLogger(__name__)

# Try to import neo4j driver (optional dependency)
try:
    from neo4j import GraphDatabase
    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False
    logger.debug("neo4j driver not available. Install: pip install neo4j")


# =============================================================================
# Graph Schema - Node Types
# =============================================================================

class NodeType(Enum):
    """Types of nodes in the security knowledge graph."""
    FILE = "File"
    FUNCTION = "Function"
    VARIABLE = "Variable"
    FINDING = "Finding"
    ENDPOINT = "Endpoint"
    SOURCE = "Source"       # Taint source
    SINK = "Sink"           # Taint sink
    LIBRARY = "Library"


class RelationshipType(Enum):
    """Types of relationships in the graph."""
    CALLS = "CALLS"             # Function -> Function
    IMPORTS = "IMPORTS"         # File -> File
    FLOWS_TO = "FLOWS_TO"       # Variable -> Variable (taint flow)
    CONTAINS = "CONTAINS"       # File -> Function/Variable
    HAS_FINDING = "HAS_FINDING" # File/Function -> Finding
    EXPOSES = "EXPOSES"         # File -> Endpoint
    USES = "USES"               # Function -> Library
    SOURCES_FROM = "SOURCES_FROM"  # Variable <- Source
    SINKS_TO = "SINKS_TO"       # Variable -> Sink


# =============================================================================
# Graph Node Dataclasses
# =============================================================================

@dataclass
class GraphNode:
    """Base class for graph nodes."""
    id: str
    node_type: NodeType
    properties: Dict[str, Any] = field(default_factory=dict)
    
    def to_cypher_create(self) -> str:
        """Generate Cypher CREATE statement for this node."""
        props = self._escape_properties()
        props_str = ", ".join(f"{k}: {v}" for k, v in props.items())
        return f"CREATE (n:{self.node_type.value} {{id: '{self._escape(self.id)}', {props_str}}})"
    
    def to_cypher_merge(self) -> str:
        """Generate Cypher MERGE statement (idempotent upsert)."""
        props = self._escape_properties()
        props_str = ", ".join(f"{k}: {v}" for k, v in props.items())
        return f"MERGE (n:{self.node_type.value} {{id: '{self._escape(self.id)}'}})\nON CREATE SET {', '.join(f'n.{k} = {v}' for k, v in props.items())}\nON MATCH SET {', '.join(f'n.{k} = {v}' for k, v in props.items())}"
    
    def _escape(self, value: str) -> str:
        """Escape string for Cypher."""
        if value is None:
            return ""
        return str(value).replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")
    
    def _escape_properties(self) -> Dict[str, str]:
        """Escape and format properties for Cypher."""
        escaped = {}
        for k, v in self.properties.items():
            if isinstance(v, str):
                escaped[k] = f"'{self._escape(v)}'"
            elif isinstance(v, bool):
                escaped[k] = "true" if v else "false"
            elif isinstance(v, (int, float)):
                escaped[k] = str(v)
            elif isinstance(v, list):
                items = ", ".join(f"'{self._escape(str(i))}'" for i in v)
                escaped[k] = f"[{items}]"
            else:
                escaped[k] = f"'{self._escape(str(v))}'"
        return escaped


@dataclass
class FileNode(GraphNode):
    """Represents a JavaScript file in the graph."""
    
    def __init__(self, file_path: str, url: Optional[str] = None, 
                 content_hash: Optional[str] = None, lines: int = 0):
        super().__init__(
            id=f"file:{file_path}",
            node_type=NodeType.FILE,
            properties={
                "path": file_path,
                "url": url or "",
                "content_hash": content_hash or "",
                "lines": lines,
                "filename": Path(file_path).name
            }
        )


@dataclass
class FunctionNode(GraphNode):
    """Represents a function/method in the graph."""
    
    def __init__(self, name: str, file_path: str, line_start: int,
                 line_end: int = 0, params: Optional[List[str]] = None,
                 is_async: bool = False, is_arrow: bool = False):
        super().__init__(
            id=f"func:{file_path}:{name}:{line_start}",
            node_type=NodeType.FUNCTION,
            properties={
                "name": name,
                "file_path": file_path,
                "line_start": line_start,
                "line_end": line_end or line_start,
                "params": params or [],
                "is_async": is_async,
                "is_arrow": is_arrow
            }
        )


@dataclass
class VariableNode(GraphNode):
    """Represents a variable in the graph."""
    
    def __init__(self, name: str, file_path: str, line: int,
                 var_type: str = "unknown", is_tainted: bool = False,
                 taint_source: Optional[str] = None):
        super().__init__(
            id=f"var:{file_path}:{name}:{line}",
            node_type=NodeType.VARIABLE,
            properties={
                "name": name,
                "file_path": file_path,
                "line": line,
                "var_type": var_type,
                "is_tainted": is_tainted,
                "taint_source": taint_source or ""
            }
        )


@dataclass
class FindingNode(GraphNode):
    """Represents a security finding in the graph."""
    
    def __init__(self, finding_id: str, vuln_type: str, severity: str,
                 title: str, file_path: str, line: int,
                 confidence: float = 0.0, description: str = ""):
        super().__init__(
            id=f"finding:{finding_id}",
            node_type=NodeType.FINDING,
            properties={
                "finding_id": finding_id,
                "vuln_type": vuln_type,
                "severity": severity,
                "title": title,
                "file_path": file_path,
                "line": line,
                "confidence": confidence,
                "description": description[:500]  # Truncate long descriptions
            }
        )


@dataclass
class SourceNode(GraphNode):
    """Represents a taint source in the graph."""
    
    def __init__(self, name: str, file_path: str, line: int,
                 source_type: str = "url", description: str = ""):
        super().__init__(
            id=f"source:{file_path}:{name}:{line}",
            node_type=NodeType.SOURCE,
            properties={
                "name": name,
                "file_path": file_path,
                "line": line,
                "source_type": source_type,
                "description": description
            }
        )


@dataclass
class SinkNode(GraphNode):
    """Represents a taint sink in the graph."""
    
    def __init__(self, name: str, file_path: str, line: int,
                 sink_category: str = "xss", description: str = ""):
        super().__init__(
            id=f"sink:{file_path}:{name}:{line}",
            node_type=NodeType.SINK,
            properties={
                "name": name,
                "file_path": file_path,
                "line": line,
                "sink_category": sink_category,
                "description": description
            }
        )


# =============================================================================
# Graph Relationship
# =============================================================================

@dataclass
class GraphRelationship:
    """Represents a relationship between two nodes."""
    from_id: str
    to_id: str
    rel_type: RelationshipType
    properties: Dict[str, Any] = field(default_factory=dict)
    
    def to_cypher(self) -> str:
        """Generate Cypher MERGE statement for this relationship."""
        props = self._format_properties()
        props_str = f" {{{props}}}" if props else ""
        return (
            f"MATCH (a {{id: '{self._escape(self.from_id)}'}}), "
            f"(b {{id: '{self._escape(self.to_id)}'}}) "
            f"MERGE (a)-[r:{self.rel_type.value}{props_str}]->(b)"
        )
    
    def _escape(self, value: str) -> str:
        """Escape string for Cypher."""
        return str(value).replace("\\", "\\\\").replace("'", "\\'")
    
    def _format_properties(self) -> str:
        """Format properties for Cypher."""
        if not self.properties:
            return ""
        parts = []
        for k, v in self.properties.items():
            if isinstance(v, str):
                parts.append(f"{k}: '{self._escape(v)}'")
            elif isinstance(v, bool):
                parts.append(f"{k}: {'true' if v else 'false'}")
            elif isinstance(v, (int, float)):
                parts.append(f"{k}: {v}")
            else:
                parts.append(f"{k}: '{self._escape(str(v))}'")
        return ", ".join(parts)


# =============================================================================
# Cypher Query Generator
# =============================================================================

class CypherQueryGenerator:
    """
    Generates Cypher queries for common security analysis patterns.
    
    Provides pre-built queries for:
    - Taint flow analysis (source to sink paths)
    - Cross-file data flow
    - Finding aggregation
    - Attack surface mapping
    """
    
    @staticmethod
    def find_all_paths_source_to_sink(source_pattern: str, sink_pattern: str, 
                                       max_depth: int = 10) -> str:
        """
        Generate query to find all paths from a source to a sink.
        
        Example: find_all_paths_source_to_sink("location.search", "eval")
        
        Args:
            source_pattern: Source pattern (e.g., "location.search", "location.*")
            sink_pattern: Sink pattern (e.g., "eval", "innerHTML")
            max_depth: Maximum path depth
            
        Returns:
            Cypher query string
        """
        return f"""
// Find all taint flow paths from {source_pattern} to {sink_pattern}
MATCH path = (source:Source)-[:FLOWS_TO*1..{max_depth}]->(sink:Sink)
WHERE source.name =~ '(?i).*{source_pattern}.*'
  AND sink.name =~ '(?i).*{sink_pattern}.*'
RETURN path,
       source.name AS source_name,
       source.file_path AS source_file,
       source.line AS source_line,
       sink.name AS sink_name,
       sink.file_path AS sink_file,
       sink.line AS sink_line,
       length(path) AS path_length
ORDER BY path_length ASC
"""

    @staticmethod
    def find_cross_file_flows(max_depth: int = 5) -> str:
        """Find data flows that cross file boundaries."""
        return f"""
// Find taint flows crossing file boundaries
MATCH path = (source:Source)-[:FLOWS_TO*1..{max_depth}]->(sink:Sink)
WHERE source.file_path <> sink.file_path
RETURN source.file_path AS source_file,
       source.name AS source_name,
       sink.file_path AS sink_file,
       sink.name AS sink_name,
       length(path) AS hops,
       [n IN nodes(path) | n.name] AS flow_chain
ORDER BY hops ASC
LIMIT 100
"""

    @staticmethod
    def find_vulnerable_entry_points() -> str:
        """Find functions that directly consume tainted input."""
        return """
// Find functions directly consuming tainted sources
MATCH (f:Function)-[:CONTAINS]->(v:Variable {is_tainted: true})
MATCH (s:Source)-[:SOURCES_FROM]->(v)
RETURN f.name AS function_name,
       f.file_path AS file,
       f.line_start AS line,
       collect(DISTINCT s.name) AS taint_sources,
       count(DISTINCT s) AS source_count
ORDER BY source_count DESC
"""

    @staticmethod
    def find_function_call_chains(function_name: str, depth: int = 5) -> str:
        """Find all call chains leading to a specific function."""
        return f"""
// Find call chains leading to {function_name}
MATCH path = (caller:Function)-[:CALLS*1..{depth}]->(target:Function)
WHERE target.name =~ '(?i).*{function_name}.*'
RETURN [n IN nodes(path) | n.name] AS call_chain,
       length(path) AS depth,
       head(nodes(path)).file_path AS entry_file
ORDER BY depth ASC
LIMIT 50
"""

    @staticmethod
    def aggregate_findings_by_file() -> str:
        """Aggregate findings by file with severity breakdown."""
        return """
// Aggregate findings by file
MATCH (file:File)-[:HAS_FINDING]->(finding:Finding)
RETURN file.path AS file_path,
       file.filename AS filename,
       count(finding) AS total_findings,
       sum(CASE WHEN finding.severity = 'critical' THEN 1 ELSE 0 END) AS critical,
       sum(CASE WHEN finding.severity = 'high' THEN 1 ELSE 0 END) AS high,
       sum(CASE WHEN finding.severity = 'medium' THEN 1 ELSE 0 END) AS medium,
       sum(CASE WHEN finding.severity = 'low' THEN 1 ELSE 0 END) AS low
ORDER BY critical DESC, high DESC, total_findings DESC
"""

    @staticmethod
    def find_import_chains(file_pattern: str) -> str:
        """Find import dependency chains for a file."""
        return f"""
// Find import chains for files matching pattern
MATCH path = (f:File)-[:IMPORTS*1..10]->(imported:File)
WHERE f.filename =~ '(?i).*{file_pattern}.*'
RETURN f.path AS root_file,
       [n IN nodes(path) | n.filename] AS import_chain,
       length(path) AS depth
ORDER BY depth DESC
"""

    @staticmethod
    def find_attack_surface() -> str:
        """Find the attack surface - all sources with paths to dangerous sinks."""
        return """
// Map the attack surface
MATCH (source:Source)-[:FLOWS_TO*]->(sink:Sink)
WHERE sink.sink_category IN ['xss', 'eval', 'code_execution', 'ssrf']
WITH source, collect(DISTINCT sink.name) AS reachable_sinks
RETURN source.name AS entry_point,
       source.source_type AS source_type,
       source.file_path AS file,
       source.line AS line,
       reachable_sinks,
       size(reachable_sinks) AS risk_score
ORDER BY risk_score DESC
"""

    @staticmethod
    def custom_query(source: str = "location.search", sink: str = "eval") -> str:
        """
        Generate the specific query requested:
        "Show me all paths from location.search to eval across all files."
        """
        return f"""
// =========================================================
// Query: All paths from {source} to {sink} across all files
// =========================================================

// Step 1: Find direct flows through variables
MATCH path = (source:Source)-[:FLOWS_TO*1..15]->(sink:Sink)
WHERE source.name CONTAINS '{source}'
  AND sink.name CONTAINS '{sink}'
RETURN 
    'Direct Flow' AS flow_type,
    source.name AS source,
    source.file_path AS source_file,
    source.line AS source_line,
    sink.name AS sink,
    sink.file_path AS sink_file,
    sink.line AS sink_line,
    length(path) AS hops,
    [n IN nodes(path) | coalesce(n.name, 'unknown')] AS variable_chain,
    [n IN nodes(path) | n.file_path] AS file_chain

UNION

// Step 2: Find flows through function calls (cross-file)
MATCH (source:Source)-[:SOURCES_FROM]->(:Variable)<-[:CONTAINS]-(f1:Function)
MATCH (f1)-[:CALLS*1..5]->(f2:Function)-[:CONTAINS]->(:Variable)-[:SINKS_TO]->(sink:Sink)
WHERE source.name CONTAINS '{source}'
  AND sink.name CONTAINS '{sink}'
RETURN 
    'Via Function Calls' AS flow_type,
    source.name AS source,
    source.file_path AS source_file,
    source.line AS source_line,
    sink.name AS sink,
    sink.file_path AS sink_file,
    sink.line AS sink_line,
    0 AS hops,
    [f1.name, '->', f2.name] AS variable_chain,
    [f1.file_path, f2.file_path] AS file_chain

ORDER BY hops ASC
"""


# =============================================================================
# Graph Exporter
# =============================================================================

class GraphExporter:
    """
    Exports JSAnalyzer findings and code analysis to Neo4j graph format.
    
    Supports:
    - Direct Neo4j database connection
    - Cypher script file generation
    - JSON export for import tools
    
    Usage:
        exporter = GraphExporter(output_dir="reports")
        
        # From findings
        exporter.add_findings(findings)
        
        # From taint analysis
        exporter.add_taint_flows(taint_flows, file_path)
        
        # Export
        exporter.export_cypher("graph.cypher")
        exporter.export_to_neo4j("bolt://localhost:7687", "neo4j", "password")
    """
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Graph data
        self.nodes: Dict[str, GraphNode] = {}
        self.relationships: List[GraphRelationship] = []
        
        # Index for quick lookups
        self._file_nodes: Dict[str, FileNode] = {}
        self._function_nodes: Dict[str, FunctionNode] = {}
        self._variable_nodes: Dict[str, VariableNode] = {}
        
        # Cypher query generator
        self.query_generator = CypherQueryGenerator()
        
        logger.info("GraphExporter initialized")
    
    def add_file(self, file_path: str, url: Optional[str] = None,
                 content_hash: Optional[str] = None, lines: int = 0) -> FileNode:
        """Add a file node to the graph."""
        node = FileNode(file_path, url, content_hash, lines)
        self.nodes[node.id] = node
        self._file_nodes[file_path] = node
        return node
    
    def add_function(self, name: str, file_path: str, line_start: int,
                     line_end: int = 0, params: Optional[List[str]] = None,
                     is_async: bool = False) -> FunctionNode:
        """Add a function node and link it to its file."""
        node = FunctionNode(name, file_path, line_start, line_end, params, is_async)
        self.nodes[node.id] = node
        self._function_nodes[node.id] = node
        
        # Create CONTAINS relationship from file
        file_id = f"file:{file_path}"
        if file_id in self.nodes:
            self.relationships.append(GraphRelationship(
                from_id=file_id,
                to_id=node.id,
                rel_type=RelationshipType.CONTAINS
            ))
        
        return node
    
    def add_variable(self, name: str, file_path: str, line: int,
                     var_type: str = "unknown", is_tainted: bool = False,
                     taint_source: Optional[str] = None) -> VariableNode:
        """Add a variable node."""
        node = VariableNode(name, file_path, line, var_type, is_tainted, taint_source)
        self.nodes[node.id] = node
        self._variable_nodes[node.id] = node
        return node
    
    def add_finding(self, finding: Any) -> Optional[FindingNode]:
        """
        Add a Finding from jsanalyzer.core.finding.Finding.
        
        Args:
            finding: Finding object with id, vulnerability_type, severity, etc.
            
        Returns:
            FindingNode or None if failed
        """
        try:
            # Extract attributes from Finding object
            finding_id = getattr(finding, 'id', str(hash(str(finding))))
            vuln_type = getattr(finding, 'vulnerability_type', None)
            if hasattr(vuln_type, 'value'):
                vuln_type = vuln_type.value
            else:
                vuln_type = str(vuln_type) if vuln_type else "unknown"
            
            severity = getattr(finding, 'severity', None)
            if hasattr(severity, 'value'):
                severity = severity.value
            else:
                severity = str(severity) if severity else "medium"
            
            title = getattr(finding, 'title', "Untitled Finding")
            description = getattr(finding, 'description', "")
            confidence = getattr(finding, 'confidence', 0.0)
            
            # Location
            location = getattr(finding, 'location', None)
            if location:
                file_path = getattr(location, 'file_path', "unknown")
                line = getattr(location, 'line_start', 0)
            else:
                file_path = getattr(finding, 'source_url', "unknown")
                line = 0
            
            node = FindingNode(
                finding_id=finding_id,
                vuln_type=vuln_type,
                severity=severity,
                title=title,
                file_path=file_path,
                line=line,
                confidence=confidence,
                description=description
            )
            self.nodes[node.id] = node
            
            # Link finding to file
            file_id = f"file:{file_path}"
            if file_id not in self.nodes:
                self.add_file(file_path)
            
            self.relationships.append(GraphRelationship(
                from_id=file_id,
                to_id=node.id,
                rel_type=RelationshipType.HAS_FINDING,
                properties={"confidence": confidence}
            ))
            
            return node
            
        except Exception as e:
            logger.error(f"Failed to add finding to graph: {e}")
            return None
    
    def add_findings(self, findings: List[Any]) -> int:
        """Add multiple findings to the graph."""
        count = 0
        for finding in findings:
            if self.add_finding(finding):
                count += 1
        logger.info(f"Added {count}/{len(findings)} findings to graph")
        return count
    
    def add_taint_flow(self, source_name: str, source_file: str, source_line: int,
                       sink_name: str, sink_file: str, sink_line: int,
                       intermediate_vars: Optional[List[Dict[str, Any]]] = None,
                       source_type: str = "url", sink_category: str = "xss") -> None:
        """
        Add a taint flow from source to sink.
        
        Args:
            source_name: Name of the taint source (e.g., "location.search")
            source_file: File containing the source
            source_line: Line number of source
            sink_name: Name of the sink (e.g., "eval")
            sink_file: File containing the sink
            sink_line: Line number of sink
            intermediate_vars: List of dicts with name, file, line for intermediate variables
            source_type: Type of source (url, storage, dom, postmessage)
            sink_category: Category of sink (xss, eval, redirect, ssrf)
        """
        # Create source node
        source_node = SourceNode(source_name, source_file, source_line, source_type)
        self.nodes[source_node.id] = source_node
        
        # Create sink node
        sink_node = SinkNode(sink_name, sink_file, sink_line, sink_category)
        self.nodes[sink_node.id] = sink_node
        
        # Ensure file nodes exist
        for file_path in {source_file, sink_file}:
            file_id = f"file:{file_path}"
            if file_id not in self.nodes:
                self.add_file(file_path)
        
        # Create flow relationships
        prev_id = source_node.id
        
        if intermediate_vars:
            for var in intermediate_vars:
                var_node = self.add_variable(
                    name=var.get("name", "unknown"),
                    file_path=var.get("file", source_file),
                    line=var.get("line", 0),
                    is_tainted=True,
                    taint_source=source_name
                )
                self.relationships.append(GraphRelationship(
                    from_id=prev_id,
                    to_id=var_node.id,
                    rel_type=RelationshipType.FLOWS_TO
                ))
                prev_id = var_node.id
        
        # Final flow to sink
        self.relationships.append(GraphRelationship(
            from_id=prev_id,
            to_id=sink_node.id,
            rel_type=RelationshipType.FLOWS_TO
        ))
    
    def add_taint_flows_from_engine(self, taint_flows: List[Any], 
                                     file_path: str) -> int:
        """
        Add taint flows from TaintEngine analysis.
        
        Args:
            taint_flows: List of TaintFlow objects from taint_engine
            file_path: Source file path
            
        Returns:
            Number of flows added
        """
        count = 0
        for flow in taint_flows:
            try:
                # Extract source info
                source = getattr(flow, 'source', None)
                if source:
                    source_name = getattr(source, 'name', 'unknown')
                    source_line = getattr(source, 'line', 0)
                    source_type = str(getattr(source, 'taint_type', 'unknown'))
                    if hasattr(source_type, 'value'):
                        source_type = source_type.value
                else:
                    continue
                
                # Extract sink info
                sink = getattr(flow, 'sink', None)
                if sink:
                    sink_name = getattr(sink, 'name', 'unknown')
                    sink_line = getattr(sink, 'line', 0)
                    sink_category = getattr(sink, 'category', 'xss')
                else:
                    continue
                
                # Extract path (intermediate variables)
                path = getattr(flow, 'path', [])
                intermediate_vars = []
                for node in path:
                    if hasattr(node, 'type') and 'identifier' in str(node.type).lower():
                        name = getattr(node, 'text', None)
                        if name:
                            name = name.decode() if isinstance(name, bytes) else str(name)
                            line = getattr(node, 'start_point', (0, 0))[0] + 1
                            intermediate_vars.append({
                                "name": name,
                                "file": file_path,
                                "line": line
                            })
                
                self.add_taint_flow(
                    source_name=source_name,
                    source_file=file_path,
                    source_line=source_line,
                    sink_name=sink_name,
                    sink_file=file_path,
                    sink_line=sink_line,
                    intermediate_vars=intermediate_vars,
                    source_type=source_type,
                    sink_category=sink_category
                )
                count += 1
                
            except Exception as e:
                logger.debug(f"Failed to add taint flow: {e}")
        
        logger.info(f"Added {count} taint flows from {file_path}")
        return count
    
    def add_function_call(self, caller_id: str, callee_id: str,
                          call_line: int = 0) -> None:
        """Add a CALLS relationship between functions."""
        self.relationships.append(GraphRelationship(
            from_id=caller_id,
            to_id=callee_id,
            rel_type=RelationshipType.CALLS,
            properties={"line": call_line}
        ))
    
    def add_import(self, importer_file: str, imported_file: str) -> None:
        """Add an IMPORTS relationship between files."""
        # Ensure both file nodes exist
        for file_path in [importer_file, imported_file]:
            file_id = f"file:{file_path}"
            if file_id not in self.nodes:
                self.add_file(file_path)
        
        self.relationships.append(GraphRelationship(
            from_id=f"file:{importer_file}",
            to_id=f"file:{imported_file}",
            rel_type=RelationshipType.IMPORTS
        ))
    
    # =========================================================================
    # Export Methods
    # =========================================================================
    
    def export_cypher(self, filename: str = "graph_export.cypher") -> Path:
        """
        Export graph as Cypher script file.
        
        Args:
            filename: Output filename
            
        Returns:
            Path to generated file
        """
        output_path = self.output_dir / filename
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("// JSAnalyzer Graph Export\n")
            f.write(f"// Generated: {datetime.now().isoformat()}\n")
            f.write(f"// Nodes: {len(self.nodes)}, Relationships: {len(self.relationships)}\n\n")
            
            # Create constraints for uniqueness
            f.write("// Schema Constraints\n")
            for node_type in NodeType:
                f.write(f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{node_type.value}) REQUIRE n.id IS UNIQUE;\n")
            f.write("\n")
            
            # Create nodes
            f.write("// Nodes\n")
            for node in self.nodes.values():
                f.write(node.to_cypher_merge() + ";\n")
            f.write("\n")
            
            # Create relationships
            f.write("// Relationships\n")
            for rel in self.relationships:
                f.write(rel.to_cypher() + ";\n")
            
            # Add example queries
            f.write("\n// ===========================================\n")
            f.write("// Example Queries\n")
            f.write("// ===========================================\n\n")
            f.write("// Query: All paths from location.search to eval\n")
            f.write("/*\n")
            f.write(self.query_generator.custom_query("location.search", "eval"))
            f.write("\n*/\n")
        
        logger.info(f"Exported Cypher script to {output_path}")
        return output_path
    
    def export_json(self, filename: str = "graph_export.json") -> Path:
        """
        Export graph as JSON for import into graph databases.
        
        Args:
            filename: Output filename
            
        Returns:
            Path to generated file
        """
        output_path = self.output_dir / filename
        
        export_data = {
            "metadata": {
                "generated": datetime.now().isoformat(),
                "node_count": len(self.nodes),
                "relationship_count": len(self.relationships)
            },
            "nodes": [
                {
                    "id": node.id,
                    "type": node.node_type.value,
                    "properties": node.properties
                }
                for node in self.nodes.values()
            ],
            "relationships": [
                {
                    "from": rel.from_id,
                    "to": rel.to_id,
                    "type": rel.rel_type.value,
                    "properties": rel.properties
                }
                for rel in self.relationships
            ]
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, default=str)
        
        logger.info(f"Exported JSON graph to {output_path}")
        return output_path
    
    def export_to_neo4j(self, uri: str, username: str, password: str,
                        database: str = "neo4j") -> bool:
        """
        Export directly to a Neo4j database.
        
        Args:
            uri: Neo4j connection URI (e.g., "bolt://localhost:7687")
            username: Database username
            password: Database password
            database: Database name (default: "neo4j")
            
        Returns:
            True if successful, False otherwise
        """
        if not NEO4J_AVAILABLE:
            logger.error("neo4j driver not installed. Install: pip install neo4j")
            return False
        
        try:
            driver = GraphDatabase.driver(uri, auth=(username, password))
            
            with driver.session(database=database) as session:
                # Create constraints
                for node_type in NodeType:
                    try:
                        session.run(
                            f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{node_type.value}) REQUIRE n.id IS UNIQUE"
                        )
                    except Exception:
                        pass  # Constraint may already exist
                
                # Create nodes in batches
                batch_size = 100
                nodes_list = list(self.nodes.values())
                
                for i in range(0, len(nodes_list), batch_size):
                    batch = nodes_list[i:i+batch_size]
                    for node in batch:
                        session.run(node.to_cypher_merge())
                
                # Create relationships
                for rel in self.relationships:
                    session.run(rel.to_cypher())
            
            driver.close()
            logger.info(f"Exported {len(self.nodes)} nodes and {len(self.relationships)} relationships to Neo4j")
            return True
            
        except Exception as e:
            logger.error(f"Failed to export to Neo4j: {e}")
            return False
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics of the graph."""
        node_counts = {}
        for node in self.nodes.values():
            node_type = node.node_type.value
            node_counts[node_type] = node_counts.get(node_type, 0) + 1
        
        rel_counts = {}
        for rel in self.relationships:
            rel_type = rel.rel_type.value
            rel_counts[rel_type] = rel_counts.get(rel_type, 0) + 1
        
        return {
            "total_nodes": len(self.nodes),
            "total_relationships": len(self.relationships),
            "nodes_by_type": node_counts,
            "relationships_by_type": rel_counts
        }
    
    def generate_query(self, source: str = "location.search", 
                       sink: str = "eval") -> str:
        """
        Generate a Cypher query to find paths from source to sink.
        
        This is the answer to: "Show me all paths from location.search to eval across all files."
        
        Args:
            source: Source pattern (default: "location.search")
            sink: Sink pattern (default: "eval")
            
        Returns:
            Cypher query string
        """
        return self.query_generator.custom_query(source, sink)
