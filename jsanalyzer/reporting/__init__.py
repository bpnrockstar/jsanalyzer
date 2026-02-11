"""
Reporting module for vulnerability reports.

Includes:
- Reporter: Main report generation (HTML, JSON, Markdown)
- EvidenceChainBuilder: Create convincing evidence chains for bug bounty reports
- SpecGenerator: OpenAPI specification generation
- GraphExporter: Neo4j graph database export for data flow visualization
- SARIFExporter: Industry-standard SARIF output for CI/CD integration
- BugBountyReportGenerator: Platform-ready bug bounty reports
"""

from jsanalyzer.reporting.reporter import Reporter
from jsanalyzer.reporting.evidence_chain import (
    EvidenceChainBuilder,
    EvidenceChain,
    EvidenceNode,
    EvidenceType,
    ExploitStep
)
from jsanalyzer.reporting.graph_exporter import (
    GraphExporter,
    CypherQueryGenerator,
    GraphNode,
    GraphRelationship,
    NodeType,
    RelationshipType,
    FileNode,
    FunctionNode,
    VariableNode,
    FindingNode,
    SourceNode,
    SinkNode
)
from jsanalyzer.reporting.sarif_exporter import SARIFExporter, export_sarif
from jsanalyzer.reporting.bugbounty_report import BugBountyReportGenerator, BugBountyReport
from jsanalyzer.reporting.pdf_exporter import PDFReportGenerator
from jsanalyzer.reporting.dashboard import ScanDashboard

__all__ = [
    "Reporter",
    "EvidenceChainBuilder",
    "EvidenceChain",
    "EvidenceNode",
    "EvidenceType",
    "ExploitStep",
    # Graph Database
    "GraphExporter",
    "CypherQueryGenerator",
    "GraphNode",
    "GraphRelationship",
    "NodeType",
    "RelationshipType",
    "FileNode",
    "FunctionNode",
    "VariableNode",
    "FindingNode",
    "SourceNode",
    "SinkNode",
    # SARIF Export
    "SARIFExporter",
    "export_sarif",
    # Bug Bounty Reports
    "BugBountyReportGenerator",
    "BugBountyReport",
    # PDF Export
    "PDFReportGenerator",
    # CLI Dashboard
    "ScanDashboard",
]
