"""
Semantic Findings Converter - Converts semantic flows to Finding objects

This bridges the gap between semantic analysis (data flows) and the
scanner's Finding format expected by the reporting system.
"""

from typing import List
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.program_behavior_model import ProgramBehaviorModel, FlowType


class SemanticFindingsConverter:
    """Converts semantic analysis results to Finding objects"""
    
    def __init__(self):
        # Map flow sink types to vulnerability types
        self.sink_to_vuln_type = {
            'eval': VulnerabilityType.COMMAND_INJECTION,
            'function_constructor': VulnerabilityType.COMMAND_INJECTION,
            'dom_xss': VulnerabilityType.DOM_XSS,
            'open_redirect': VulnerabilityType.OPEN_REDIRECT,
            'postMessage_sink': VulnerabilityType.INSECURE_POSTMESSAGE,
        }
        
        # Map sink severity to Severity enum
        self.severity_map = {
            'critical': Severity.CRITICAL,
            'high': Severity.HIGH,
            'medium': Severity.MEDIUM,
            'low': Severity.LOW,
        }
        
        # Map flow types to descriptions
        self.flow_type_descriptions = {
            FlowType.DIRECT: "Direct data flow",
            FlowType.ASYNC: "Asynchronous data flow via setTimeout/setInterval",
            FlowType.EVENT_DRIVEN: "Event-driven data flow via addEventListener",
            FlowType.CALLBACK: "Callback-based data flow",
            FlowType.PROMISE_CHAIN: "Promise chain data flow",
            FlowType.STATE_MUTATION: "State mutation data flow (React/Vue)",
        }
    
    def convert_flows_to_findings(self, behavior_model: ProgramBehaviorModel, file_path: str) -> List[Finding]:
        """Convert exploitable data flows to Finding objects"""
        findings = []
        
        # Get exploitable flows
        exploitable_flows = behavior_model.get_exploitable_flows()
        
        for flow in exploitable_flows:
            # Determine vulnerability type from sink
            vuln_type = self.sink_to_vuln_type.get(flow.sink.type, VulnerabilityType.OTHER)
            
            # Determine severity
            severity = self.severity_map.get(flow.sink.severity, Severity.MEDIUM)
            
            # Build description
            flow_desc = self.flow_type_descriptions.get(flow.flow_type, "Data flow")
            description = (
                f"{flow_desc} from {flow.source.type} source to {flow.sink.type} sink. "
                f"Tainted variable '{flow.source.variable_name}' flows through path: {' → '.join(flow.path)}"
            )
            
            if flow.transformations:
                description += f" Transformations: {', '.join(flow.transformations)}"
            
            # Extract location from sink
            location_parts = flow.sink.location.split(':')
            line_num = int(location_parts[-1]) if len(location_parts) > 1 else 1
            
            # Create finding
            finding = Finding(
                vulnerability_type=vuln_type,
                title=f"{vuln_type.value.replace('_', ' ').title()} via {flow.flow_type.value} flow",
                description=description,
                severity=severity,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=flow.sink.context.get('code_snippet', '')[:200]
                ),
                ast_score=0.9,  # High confidence from semantic analysis
                ai_score=0.85,  # Semantic reasoning provides high confidence
                context_score=0.9,
                metadata={
                    'semantic_flow': True,
                    'flow_type': flow.flow_type.value,
                    'source_type': flow.source.type,
                    'source_location': flow.source.location,
                    'sink_type': flow.sink.type,
                    'data_path': flow.path,
                    'transformations': flow.transformations,
                    'sanitizations': flow.sanitizations,
                }
            )
            
            findings.append(finding)
        
        # Convert state-based vulnerabilities
        state_vulns = behavior_model.analyze_state_based_vulnerabilities()
        for state_vuln in state_vulns:
            # Extract location
            location_parts = state_vuln.get('location', ':1').split(':')
            line_num = int(location_parts[-1]) if len(location_parts) > 1 else 1
            
            finding = Finding(
                vulnerability_type=VulnerabilityType.OTHER,
                title=f"State-based vulnerability: {state_vuln['type']}",
                description=state_vuln['description'],
                severity=Severity.HIGH if 'race' in state_vuln['type'] else Severity.MEDIUM,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num
                ),
                ast_score=0.85,
                ai_score=0.8,
                context_score=0.85,
                metadata={
                    'semantic_state_vuln': True,
                    'state_type': state_vuln['type'],
                    'state_var': state_vuln.get('state_var', 'unknown'),
                }
            )
            findings.append(finding)
        
        # Convert async vulnerabilities
        async_vulns = behavior_model.analyze_async_vulnerability_patterns()
        for async_vuln in async_vulns:
            location_parts = async_vuln.get('location', ':1').split(':')
            line_num = int(location_parts[-1]) if len(location_parts) > 1 else 1
            
            finding = Finding(
                vulnerability_type=VulnerabilityType.OTHER,
                title=f"Async vulnerability: {async_vuln['type']}",
                description=async_vuln['description'],
                severity=Severity.MEDIUM,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num
                ),
                ast_score=0.8,
                ai_score=0.75,
                context_score=0.8,
                metadata={
                    'semantic_async_vuln': True,
                    'async_type': async_vuln['type'],
                }
            )
            findings.append(finding)
        
        return findings
