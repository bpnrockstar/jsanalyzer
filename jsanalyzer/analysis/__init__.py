"""
Analysis module for vulnerability detection.

Comprehensive suite of 22 AST-based detectors with Three-Gate validation.

NEW HIGH-VALUE DETECTORS:
- IDORDetector: Insecure Direct Object Reference detection
- GraphQLDetector: GraphQL-specific vulnerability detection  
- RaceConditionDetector: TOCTOU and race condition detection
- JWTDetector: Upgraded with algorithm confusion attacks
"""

# Core components
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.taint_engine import TaintEngine, TaintFlow, TaintSource, TaintSink
from jsanalyzer.analysis.call_graph import CallGraph, FunctionInfo
from jsanalyzer.analysis.detector import Analyzer
from jsanalyzer.analysis.patterns import VulnerabilityPatterns

# Vulnerability detectors (22 total - 19 original + 3 new high-value)
from jsanalyzer.analysis.dom_xss_detector import DOMXSSDetector
from jsanalyzer.analysis.secrets_detector import SecretsDetector
from jsanalyzer.analysis.auth_bypass_detector import AuthBypassDetector
from jsanalyzer.analysis.business_logic_detector import BusinessLogicDetector
from jsanalyzer.analysis.prototype_pollution_detector import PrototypePollutionDetector
from jsanalyzer.analysis.open_redirect_detector import OpenRedirectDetector
from jsanalyzer.analysis.library_cve_scanner import LibraryCVEScanner
from jsanalyzer.analysis.cors_detector import CORSDetector
from jsanalyzer.analysis.configuration_detector import ConfigurationDetector
from jsanalyzer.analysis.memory_leak_detector import MemoryLeakDetector
from jsanalyzer.analysis.jwt_detector import JWTDetector
from jsanalyzer.analysis.template_injection_detector import TemplateInjectionDetector
from jsanalyzer.analysis.info_disclosure_detector import InfoDisclosureDetector
from jsanalyzer.analysis.csrf_detector import CSRFDetector
from jsanalyzer.analysis.redos_detector import ReDoSDetector
from jsanalyzer.analysis.weak_crypto_detector import WeakCryptoDetector
from jsanalyzer.analysis.websocket_detector import WebSocketDetector
from jsanalyzer.analysis.sri_detector import SRIDetector
from jsanalyzer.analysis.tabnabbing_detector import TabnabbingDetector
from jsanalyzer.analysis.clickjacking_detector import ClickjackingDetector
from jsanalyzer.analysis.post_message_detector import PostMessageDetector
from jsanalyzer.analysis.endpoint_detector import EndpointDetector
from jsanalyzer.analysis.dependency_auditor import DependencyAuditor
from jsanalyzer.analysis.attribute_injection_detector import AttributeInjectionDetector

# NEW HIGH-VALUE BUG BOUNTY DETECTORS
from jsanalyzer.analysis.idor_detector import IDORDetector
from jsanalyzer.analysis.graphql_detector import GraphQLDetector
from jsanalyzer.analysis.race_condition_detector import RaceConditionDetector
from jsanalyzer.analysis.zip_slip_detector import ZipSlipDetector

# PHASE 16: FRAMEWORK-SPECIFIC DETECTORS
from jsanalyzer.analysis.react_detector import ReactSecurityDetector
from jsanalyzer.analysis.nextjs_detector import NextJSSecurityDetector
from jsanalyzer.analysis.vue_detector import VueSecurityDetector

# PHASE 12-14: CLAUDE-LEVEL REASONING COMPONENTS
from jsanalyzer.analysis.natural_language_analyzer import NaturalLanguageAnalyzer, SecurityIntent, IdentifierIntent
from jsanalyzer.analysis.explainable_ai import ExplainableAI, Explanation
from jsanalyzer.analysis.uncertainty_quantifier import UncertaintyQuantifier, UncertaintyScore, UncertaintyType
from jsanalyzer.analysis.reasoning_chain_formatter import ReasoningChainFormatter, ReasoningChain, ReasoningStep

# PHASE 16: ADVANCED DOMAIN KNOWLEDGE (10/10 RATING)
from jsanalyzer.analysis.framework_knowledge_base import FrameworkKnowledgeBase, FrameworkType, FrameworkVulnerability, FrameworkProtection
from jsanalyzer.analysis.domain_knowledge_engine import DomainKnowledgeEngine, SecurityDomain, SecurityPattern, AttackVector
from jsanalyzer.analysis.advanced_business_logic_analyzer import AdvancedBusinessLogicAnalyzer, BusinessFlowType, BusinessFlow, LogicFlaw
from jsanalyzer.analysis.sensitive_data_detector import SensitiveDataFlowDetector

# ADDITIONAL CRITICAL DETECTORS
from jsanalyzer.analysis.oauth_detector import OAuthDetector
from jsanalyzer.analysis.eval_detector import EvalDetector
from jsanalyzer.analysis.ssrf_detector import SSRFDetector

# EXPERT-LEVEL ADVANCED DETECTORS
from jsanalyzer.analysis.nosql_injection_detector import NoSQLInjectionDetector
from jsanalyzer.analysis.ssji_detector import ServerSideJSInjectionDetector
from jsanalyzer.analysis.sql_injection_detector import SQLInjectionDetector
from jsanalyzer.analysis.ldap_injection_detector import LDAPInjectionDetector
from jsanalyzer.analysis.xpath_injection_detector import XPathInjectionDetector
from jsanalyzer.analysis.xxe_detector import XXEDetector  # NEW: XML External Entity detector

# PHASE 4: NEW ADVANCED DETECTORS (Bug Bounty Enhancement)
from jsanalyzer.analysis.hpp_detector import HTTPParameterPollutionDetector
from jsanalyzer.analysis.css_injection_detector import CSSInjectionDetector
from jsanalyzer.analysis.mass_assignment_detector import MassAssignmentDetector
from jsanalyzer.analysis.path_traversal_detector import PathTraversalDetector

# UNREFERENCED HUNTER - Bug Bounty Gold Module
from jsanalyzer.analysis.unreferenced_hunter import (
    UnreferencedHunter, 
    OrphanedEndpoint, 
    CommentSecret, 
    DeadCode
)

# FRAMEWORK DETECTOR - React/Vue/Angular/Svelte Awareness
from jsanalyzer.analysis.framework_detector import (
    FrameworkDetector,
    Framework,
    FrameworkVulnerability,
    get_all_framework_sinks,
    get_all_framework_sources
)

# SYMBOLIC EXECUTION ENGINE - Abstract value tracking for obfuscated code
from jsanalyzer.analysis.symbolic_executor import (
    SymbolicExecutor,
    AbstractValue,
    AbstractValueType,
    TrustLevel,
    ExecutionState
)

# SOURCE MAP EXTRACTOR - Extract original source from minified JS
from jsanalyzer.analysis.sourcemap_extractor import (
    SourceMapExtractor,
    ExtractedSource,
    extract_sources
)

# NEW ADVANCED DETECTORS (Expert-Level)
from jsanalyzer.analysis.nosql_injection_detector import NoSQLInjectionDetector
from jsanalyzer.analysis.ssji_detector import ServerSideJSInjectionDetector

# INTER-FILE TAINT ANALYSIS - Cross-module vulnerability tracking
from jsanalyzer.analysis.inter_file_taint import (
    InterFileTaintAnalyzer,
    ModuleExport,
    ModuleImport,
    CrossFileFlow
)

# CONFIDENCE CALIBRATION - Dynamic confidence adjustment
from jsanalyzer.analysis.confidence_calibrator import (
    ConfidenceCalibrator,
    ConfidenceSignal,
    calibrate_findings
)

# NEW ELITE DETECTORS (Top 0.1% Bug Hunter Features)
from jsanalyzer.analysis.auth_bypass_client_detector import ClientAuthBypassDetector
from jsanalyzer.analysis.payment_flow_detector import PaymentFlowDetector
from jsanalyzer.analysis.api_schema_extractor import APISchemaExtractor
from jsanalyzer.analysis.chunk_analyzer import ChunkAnalyzer
from jsanalyzer.analysis.historical_diff import HistoricalDiffAnalyzer

# CLAUDE-JS-REASONER v2 — Fact-Based Semantic Reasoning Engine
from jsanalyzer.analysis.reasoning_engine import (
    SemanticBusinessReasoner,  # Renamed from BusinessLogicReasoner to avoid duplicate
    IntentClassifier,
    IntentCategory,
    VariableRoleType,
    TrustBoundary,
)

# STANDALONE REASONING MODULES (Flaws 1-10 fixes)
from jsanalyzer.analysis.role_inference_engine import (
    RoleInferenceEngine as StandaloneRoleEngine,
    VariableRole as RoleVariable,
    OwnerType,
)
from jsanalyzer.analysis.decision_flow_analyzer import (
    DecisionFlowAnalyzer,
    BusinessLogicFact,
    ControllingVariable,
)
from jsanalyzer.analysis.workflow_state_model import (
    WorkflowStateModelBuilder,
    WorkflowFact,
    WorkflowStepType,
)
from jsanalyzer.analysis.global_data_graph import (
    GlobalDataGraph,
    GlobalSymbol,
    DataEdge,
)

# PHASE 5: Cross-File Module Resolution
from jsanalyzer.analysis.module_resolver import (
    ModuleResolver,
    ResolvedImport,
    ModuleDependency,
)

# Filters
from jsanalyzer.analysis.false_positive_filter import FalsePositiveFilter, filter_findings
from jsanalyzer.analysis.exploit_chain_detector import ExploitChainDetector
from jsanalyzer.analysis.business_logic_fuzzer import BusinessLogicFuzzer

# PHASE 2: Execution Context Detection + Type Inference
from jsanalyzer.analysis.execution_context import ExecutionContextDetector, ExecutionContext
from jsanalyzer.analysis.type_inference import TypeInferenceEngine, JSType

# PHASE 9: CLAUDE-STYLE REASONING ENGINE (LLM-like semantic analysis)
from jsanalyzer.analysis.claude_style_engine import ClaudeStyleEngine, ClaudeAnalysisResult
from jsanalyzer.analysis.intent_classifier import IntentClassifier, FunctionIntent
from jsanalyzer.analysis.variable_semantics import VariableSemantics, VariableSemantic
from jsanalyzer.analysis.context_scorer import ContextScorer, ContextualScore, ConfidenceLevel

# PHASE 10: ADVANCED SEMANTIC ANALYSIS (Beyond pattern matching - pure static analysis)
from jsanalyzer.analysis.semantic_taint_analyzer import SemanticTaintAnalyzer
from jsanalyzer.analysis.program_behavior_model import ProgramBehaviorModel, DataFlow, FlowType
from jsanalyzer.analysis.unified_reasoning_layer import UnifiedReasoningLayer, ExploitChain
from jsanalyzer.analysis.enhanced_fp_filter import EnhancedFalsePositiveFilter, EvidenceChain

# PHASE 11: PERFORMANCE & INTER-PROCEDURAL ANALYSIS
from jsanalyzer.analysis.semantic_findings_converter import SemanticFindingsConverter
from jsanalyzer.analysis.interprocedural_analyzer import InterProceduralAnalyzer, FunctionSignature, CallSite
from jsanalyzer.analysis.performance_optimizer import PerformanceOptimizer

# SYMBOLIC EXECUTION & ADVANCED PERFORMANCE (Beyond Pattern Matching)
from jsanalyzer.analysis.symbolic_executor import (
    SymbolicExecutor, 
    AbstractValue, 
    AbstractValueType, 
    TrustLevel,
    ExecutionState,
    SymbolicTaintIntegration
)
from jsanalyzer.analysis.performance_cache import (
    FileHashCache,
    IncrementalAnalyzer,
    ParallelWorkScheduler,
    ChunkedFileReader,
    CachedAnalysis
)

__all__ = [
    # Core
    "ASTParser", "ASTNode",
    "TaintEngine", "TaintFlow", "TaintSource", "TaintSink",
    "CallGraph", "FunctionInfo",
    "Analyzer", "VulnerabilityPatterns",
    
    # Detectors (22 total)
    "DOMXSSDetector",
    "SecretsDetector", 
    "AuthBypassDetector",
    "BusinessLogicDetector",
    "PrototypePollutionDetector",
    "OpenRedirectDetector",
    "LibraryCVEScanner",
    "CORSDetector",
    "JWTDetector",
    "TemplateInjectionDetector",
    "InfoDisclosureDetector",
    "CSRFDetector",
    "ReDoSDetector",
    "WeakCryptoDetector",
    "WebSocketDetector",
    "SRIDetector",
    "TabnabbingDetector",
    "ClickjackingDetector",
    "PostMessageDetector",
    "EndpointDetector",
    "DependencyAuditor",
    "AttributeInjectionDetector",
    
    # NEW HIGH-VALUE DETECTORS
    "IDORDetector",
    "GraphQLDetector", 
    "RaceConditionDetector",
    "ZipSlipDetector",
    "SensitiveDataFlowDetector",
    
    # ADDITIONAL CRITICAL DETECTORS
    "OAuthDetector",
    "EvalDetector",
    "SSRFDetector",
    
    # UNREFERENCED HUNTER - Bug Bounty Gold
    "UnreferencedHunter",
    "OrphanedEndpoint",
    "CommentSecret",
    "DeadCode",
    
    # FRAMEWORK DETECTOR - React/Vue/Angular/Svelte
    "FrameworkDetector",
    "Framework",
    "FrameworkVulnerability",
    "get_all_framework_sinks",
    "get_all_framework_sources",
    
    # SYMBOLIC EXECUTION ENGINE - Abstract value tracking
    "SymbolicExecutor",
    "AbstractValue",
    "AbstractValueType",
    "TrustLevel",
    "ExecutionState",
    
    # SOURCE MAP EXTRACTOR - Original source extraction
    "SourceMapExtractor",
    "ExtractedSource",
    "extract_sources",
    
    # NEW ADVANCED DETECTORS (Expert-Level)
    "NoSQLInjectionDetector",
    "ServerSideJSInjectionDetector",
    "SQLInjectionDetector",  # ADDED: Missing from __all__
    "LDAPInjectionDetector",  # ADDED: Missing from __all__
    "XPathInjectionDetector",  # ADDED: Missing from __all__
    "XXEDetector",  # NEW: XML External Entity detector

    # PHASE 4: NEW ADVANCED DETECTORS
    "HTTPParameterPollutionDetector",
    "CSSInjectionDetector",
    "MassAssignmentDetector",
    "PathTraversalDetector",
    
    # INTER-FILE TAINT ANALYSIS
    "InterFileTaintAnalyzer",
    "ModuleExport",
    "ModuleImport",
    "CrossFileFlow",
    
    # CONFIDENCE CALIBRATION
    "ConfidenceCalibrator",
    "ConfidenceSignal",
    "calibrate_findings",
    
    # NEW ELITE DETECTORS (Top 0.1% Features)
    "ClientAuthBypassDetector",
    "PaymentFlowDetector",
    "APISchemaExtractor",
    "ChunkAnalyzer",
    "HistoricalDiffAnalyzer",
    
    # Filters
    "FalsePositiveFilter",
    "FalsePositiveFilter",
    "filter_findings",
    
    # PHASE 5: The "Unstoppable" Features
    "ExploitChainDetector",
    "BusinessLogicFuzzer",

    # CLAUDE-JS-REASONER v2 — Fact-Based Reasoning Engine
    "SemanticBusinessReasoner",  # Renamed from BusinessLogicReasoner to avoid duplicate
    "IntentClassifier",
    "IntentCategory",
    "VariableRoleType",
    "TrustBoundary",

    # STANDALONE REASONING MODULES
    "StandaloneRoleEngine",
    "RoleVariable",
    "OwnerType",
    "DecisionFlowAnalyzer",
    "BusinessLogicFact",
    "ControllingVariable",
    "WorkflowStateModelBuilder",
    "WorkflowFact",
    "WorkflowStepType",
    "GlobalDataGraph",
    "GlobalSymbol",
    "DataEdge",

    # PHASE 5: Cross-File Module Resolution
    "ModuleResolver",
    "ResolvedImport",
    "ModuleDependency",

    # PHASE 2: Execution Context + Type Inference
    "ExecutionContextDetector",
    "ExecutionContext",
    "TypeInferenceEngine",
    "JSType",
    
    # PHASE 9: Claude-Style Reasoning Engine
    "ClaudeStyleEngine",
    "ClaudeAnalysisResult",
    "IntentClassifier",
    "FunctionIntent",
    "VariableSemantics",
    "VariableSemantic",
    "ContextScorer",
    "ContextualScore",
    "ConfidenceLevel",
    
    # PHASE 10: Advanced Semantic Analysis (Beyond LLM Capabilities)
    "SemanticTaintAnalyzer",
    "ProgramBehaviorModel",
    "UnifiedReasoningLayer",
    "EnhancedFalsePositiveFilter",
    "DataFlow",
    "FlowType",
    "EvidenceChain",
    "ExploitChain",
    
    # PHASE 11: Performance & Inter-Procedural Analysis
    "SemanticFindingsConverter",
    "InterProceduralAnalyzer",
    "PerformanceOptimizer",
    "FunctionSignature",
    "CallSite",
    
    # PHASE 12-14: CLAUDE-LEVEL REASONING (Natural Language + Explainability)
    "NaturalLanguageAnalyzer",
    "SecurityIntent",
    "IdentifierIntent",
    "ExplainableAI",
    "Explanation",
    "UncertaintyQuantifier",
    "UncertaintyScore",
    "UncertaintyType",
    "ReasoningChainFormatter",
    "ReasoningChain",
    "ReasoningStep",
    
    # PHASE 16: ADVANCED DOMAIN KNOWLEDGE (10/10 Rating)
    "FrameworkKnowledgeBase",
    "FrameworkType",
    "FrameworkVulnerability",
    "FrameworkProtection",
    "DomainKnowledgeEngine",
    "SecurityDomain",
    "SecurityPattern",
    "AttackVector",
    "AdvancedBusinessLogicAnalyzer",
    "BusinessFlowType",
    "BusinessFlow",
    "LogicFlaw",
    
    # SYMBOLIC EXECUTION & ADVANCED PERFORMANCE
    "SymbolicExecutor",
    "AbstractValue",
    "AbstractValueType",
    "TrustLevel",
    "ExecutionState",
    "SymbolicTaintIntegration",
    "FileHashCache",
    "IncrementalAnalyzer",
    "ParallelWorkScheduler",
    "ChunkedFileReader",
    "CachedAnalysis",
]
