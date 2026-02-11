"""
Inter-Procedural Flow Analyzer - Tracks data flows across function boundaries

This addresses the limitation that current analysis only works within single functions.
Enables detection of vulnerabilities where:
- Tainted data is passed as function argument
- Function returns tainted data
- Object properties carry tainted data across functions
"""

from typing import Dict, List, Set, Optional, Any
from dataclasses import dataclass, field
from jsanalyzer.analysis.program_behavior_model import DataSource, DataSink, DataFlow, FlowType


@dataclass
class FunctionSignature:
    """Represents a function's taint signature"""
    function_name: str
    tainted_params: Set[int] = field(default_factory=set)  # Which parameters are tainted
    returns_taint: bool = False
    taint_propagation: Dict[int, List[int]] = field(default_factory=dict)  # param[i] -> affects param[j]


@dataclass
class CallSite:
    """Represents a function call with arguments"""
    function_name: str
    arguments: List[str]  # Variable names passed as arguments
    location: str
    return_assigned_to: Optional[str] = None


class InterProceduralAnalyzer:
    """Analyzes data flows across function boundaries"""
    
    def __init__(self):
        self.function_signatures: Dict[str, FunctionSignature] = {}
        self.call_sites: List[CallSite] = []
        self.tainted_vars: Set[str] = set()
        
    def register_function(self, function_name: str):
        """Register a function for inter-procedural analysis"""
        if function_name not in self.function_signatures:
            self.function_signatures[function_name] = FunctionSignature(function_name=function_name)
    
    def mark_param_tainted(self, function_name: str, param_index: int):
        """Mark a function parameter as tainted"""
        if function_name not in self.function_signatures:
            self.register_function(function_name)
        self.function_signatures[function_name].tainted_params.add(param_index)
    
    def mark_function_returns_taint(self, function_name: str):
        """Mark that a function returns tainted data"""
        if function_name not in self.function_signatures:
            self.register_function(function_name)
        self.function_signatures[function_name].returns_taint = True
    
    def register_call_site(self, call_site: CallSite):
        """Register a function call for analysis"""
        self.call_sites.append(call_site)
    
    def analyze_interprocedural_flows(self, tainted_vars: Set[str]) -> List[DataFlow]:
        """
        Analyze flows across function boundaries.
        
        Algorithm:
        1. For each call site, check if arguments are tainted
        2. If tainted argument matches function's tainted params, propagate taint
        3. If function returns taint, mark return value as tainted
        4. Iterate until fixed point (no new tainted variables)
        """
        self.tainted_vars = tainted_vars.copy()
        flows = []
        
        # Fixed point iteration
        max_iterations = 10
        for iteration in range(max_iterations):
            new_tainted = set()
            
            for call_site in self.call_sites:
                func_sig = self.function_signatures.get(call_site.function_name)
                if not func_sig:
                    continue
                
                # Check if any arguments are tainted
                for i, arg_var in enumerate(call_site.arguments):
                    if arg_var in self.tainted_vars and i in func_sig.tainted_params:
                        # Tainted argument passed to tainted parameter
                        if func_sig.returns_taint and call_site.return_assigned_to:
                            # Return value is tainted
                            new_tainted.add(call_site.return_assigned_to)
                            
                            # Create flow
                            flows.append(self._create_interprocedural_flow(
                                source_var=arg_var,
                                sink_var=call_site.return_assigned_to,
                                function_name=call_site.function_name,
                                location=call_site.location
                            ))
            
            if not new_tainted:
                break  # Fixed point reached
            
            self.tainted_vars.update(new_tainted)
        
        return flows
    
    def _create_interprocedural_flow(self, source_var: str, sink_var: str, 
                                     function_name: str, location: str) -> DataFlow:
        """Create a data flow representing inter-procedural taint"""
        source = DataSource(
            type='interprocedural',
            location=location,
            variable_name=source_var
        )
        
        # Note: This is a pseudo-sink (not a real vulnerability sink)
        # Just tracking intermediate taint propagation
        sink = DataSink(
            type='interprocedural',
            location=location,
            severity='info',
            context={'function': function_name}
        )
        
        return DataFlow(
            source=source,
            sink=sink,
            flow_type=FlowType.CALLBACK,
            path=[source_var, f'call_{function_name}', sink_var]
        )
    
    def extract_from_ast(self, ast_node, parser) -> None:
        """
        Extract function signatures and call sites from AST.
        
        Simplified implementation - real version would deeply analyze AST.
        """
        # This is a placeholder for full AST-based extraction
        # Would need to:
        # 1. Find all function definitions
        # 2. Analyze which params are used in sinks (mark as tainted)
        # 3. Analyze if return value depends on tainted params
        # 4. Find all call sites and extract arguments
        pass
    
    def get_tainted_functions(self) -> List[str]:
        """Get list of functions that propagate taint"""
        return [
            name for name, sig in self.function_signatures.items()
            if sig.tainted_params or sig.returns_taint
        ]
