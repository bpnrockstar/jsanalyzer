"""
Phase 1 Integration Example — How to Wire Into Existing Taint Engines

This file shows how to integrate the new Phase 1 modules into your existing
TaintEngine and InverseTaintEngine without breaking existing functionality.

Bug Bounty Hunter Value:
-------------------------
This integration transforms the scanner from "pattern matching" to "exploitability reasoning".

BEFORE Phase 1:
  Finding: userInput flows to innerHTML
  Result: Report it (even if DOMPurify.sanitize() is used)

AFTER Phase 1:
  Finding: userInput flows to innerHTML via DOMPurify.sanitize()
  Analysis: DOMPurify is FULLY_EFFECTIVE for XSS_HTML sinks
  Result: Suppress finding (correctly sanitized)

  Finding: userInput flows to innerHTML via encodeURIComponent()
  Analysis: encodeURIComponent is INEFFECTIVE for XSS_HTML sinks
  Result: BOOST confidence — this is a sanitizer bypass!
"""

# ============================================================
# Example 1: Integrating into TaintEngine
# ============================================================

def example_taint_engine_integration():
    """
    Shows how to modify TaintEngine to use exploitability analysis.
    
    Add this to TaintEngine.analyze() or TaintEngine._check_flow():
    """
    
    from jsanalyzer.analysis.exploitability_analyzer import assess_taint_flow_exploitability
    
    # Existing taint flow detection code...
    # You've found: source → sink with optional sanitizers
    
    source_code = "location.hash"
    sink_code = "element.innerHTML"
    sink_type = "innerHTML"
    sink_category = "xss"
    sanitizers = ["encodeURIComponent(data)"]  # Found in the flow
    receiver_code = "element"  # The receiver of .innerHTML
    
    # NEW: Assess exploitability
    assessment = assess_taint_flow_exploitability(
        source_code=source_code,
        sink_code=sink_code,
        sink_type=sink_type,
        sink_category=sink_category,
        sanitizers=sanitizers,
        receiver_code=receiver_code,
        method_name="innerHTML"
    )
    
    # Use the assessment to decide what to do
    if not assessment.is_exploitable:
        # Suppress the finding
        print(f"✅ Suppressed: {assessment.reasoning}")
        return None  # Don't add to findings
    
    # Keep the finding but adjust confidence
    confidence = assessment.confidence
    reasoning = " | ".join(assessment.reasoning)
    
    print(f"🚨 Finding: {source_code} → {sink_code}")
    print(f"   Confidence: {confidence:.2f}")
    print(f"   Reasoning: {reasoning}")
    
    # Return the finding with adjusted confidence
    return {
        "source": source_code,
        "sink": sink_code,
        "confidence": confidence,
        "reasoning": reasoning,
        "exploitability_assessment": assessment
    }


# ============================================================
# Example 2: Integrating Receiver-Type Gating for Generic Sinks
# ============================================================

def example_receiver_gating():
    """
    Shows how to gate generic sinks like .find(), .query(), .update().
    
    Add this check BEFORE marking a node as a sink:
    """
    
    from jsanalyzer.analysis.receiver_type_gate import ReceiverTypeGate
    
    gate = ReceiverTypeGate(strict_mode=False)  # Conservative mode
    
    # You've found a call to .find()
    receiver_code = "items"  # Could be Array or MongoDB collection
    method_name = "find"
    sink_category = "nosql_injection"
    
    # Check if this should be gated
    should_suppress, confidence_mult, reasoning = gate.should_gate_finding(
        receiver_code, method_name, sink_category
    )
    
    if should_suppress:
        print(f"✅ Suppressed: {reasoning}")
        return None  # Don't mark as sink
    
    if confidence_mult < 1.0:
        print(f"⚠️ Reduced confidence: {reasoning}")
        # Mark as sink but with reduced confidence
        return {"confidence": confidence_mult, "reasoning": reasoning}
    
    # Mark as sink at full confidence
    return {"confidence": 1.0, "reasoning": reasoning}


# ============================================================
# Example 3: Integrating Sanitizer Effectiveness Validation
# ============================================================

def example_sanitizer_validation():
    """
    Shows how to validate sanitizers for specific sinks.
    
    Add this when checking if a flow is sanitized:
    """
    
    from jsanalyzer.analysis.sanitizer_effectiveness import (
        SanitizerEffectivenessValidator,
        EffectivenessLevel
    )
    
    validator = SanitizerEffectivenessValidator()
    
    # You've found a sanitizer in the taint flow
    sanitizer_code = "DOMPurify.sanitize(userInput)"
    sink_type = "innerHTML"
    
    # Validate effectiveness
    effectiveness, conf_mult, reasoning = validator.validate_sanitizer(
        sanitizer_code, sink_type
    )
    
    if effectiveness == EffectivenessLevel.FULLY_EFFECTIVE:
        print(f"✅ Sanitizer effective: {reasoning}")
        return {"is_sanitized": True, "confidence": 0.0}  # Suppress finding
    
    elif effectiveness == EffectivenessLevel.INEFFECTIVE:
        print(f"🚨 SANITIZER BYPASS: {reasoning}")
        return {"is_sanitized": False, "confidence": 1.2}  # BOOST confidence
    
    elif effectiveness == EffectivenessLevel.PARTIALLY_EFFECTIVE:
        print(f"⚠️ Partial sanitization: {reasoning}")
        return {"is_sanitized": False, "confidence": conf_mult}  # Reduce confidence
    
    else:  # CONTEXT_DEPENDENT
        print(f"❓ Context-dependent: {reasoning}")
        return {"is_sanitized": False, "confidence": conf_mult}


# ============================================================
# Example 4: Complete Integration in TaintEngine._check_flow()
# ============================================================

def example_complete_integration():
    """
    Complete example showing how to modify TaintEngine._check_flow()
    to use all Phase 1 components.
    """
    
    from jsanalyzer.analysis.exploitability_analyzer import get_exploitability_analyzer
    
    # Initialize the analyzer (do this once in __init__)
    analyzer = get_exploitability_analyzer(strict_receivers=False)
    
    # Existing taint flow detection...
    # Assume you have:
    source = {
        "code": "location.hash",
        "line": 10,
        "type": "url"
    }
    sink = {
        "code": "element.innerHTML",
        "line": 25,
        "type": "innerHTML",
        "category": "xss",
        "receiver": "element",
        "method": "innerHTML"
    }
    sanitizers = ["encodeURIComponent(data)"]
    function_name = "handleUserInput"
    
    # NEW: Assess exploitability
    assessment = analyzer.assess_exploitability(
        source_code=source["code"],
        sink_code=sink["code"],
        sink_type=sink["type"],
        sink_category=sink["category"],
        sanitizers=sanitizers,
        receiver_code=sink.get("receiver"),
        method_name=sink.get("method"),
        function_name=function_name,
        source_line=source["line"],
        sink_line=sink["line"]
    )
    
    # Decision logic
    if not assessment.is_exploitable:
        # Suppressed — don't add to findings
        return None
    
    # Create finding with adjusted confidence
    finding = {
        "type": "XSS",
        "severity": "high" if assessment.confidence > 0.8 else "medium",
        "confidence": assessment.confidence,
        "source": source["code"],
        "sink": sink["code"],
        "source_line": source["line"],
        "sink_line": sink["line"],
        "sanitizers": sanitizers,
        "reasoning": " | ".join(assessment.reasoning),
        
        # Include full assessment for debugging/reporting
        "exploitability": {
            "source_controllable": assessment.source_controllable,
            "sink_dangerous": assessment.sink_dangerous,
            "sanitizer_effective": assessment.sanitizer_effective,
            "path_reachable": assessment.path_reachable,
            "receiver_gate_applied": assessment.receiver_gate_applied,
            "sanitizer_validation_applied": assessment.sanitizer_validation_applied
        }
    }
    
    return finding


# ============================================================
# Example 5: Adding --strict-receivers CLI Flag
# ============================================================

def example_cli_integration():
    """
    Shows how to add the --strict-receivers flag to the CLI.
    
    Add this to cli.py or wherever you parse arguments:
    """
    
    import argparse
    
    parser = argparse.ArgumentParser(description="JSAnalyzer")
    
    # Existing arguments...
    
    # NEW: Phase 1 flags
    parser.add_argument(
        '--strict-receivers',
        action='store_true',
        help='Drop findings on unknown receivers (aggressive filtering). '
             'Default: keep findings but reduce confidence (conservative).'
    )
    
    args = parser.parse_args()
    
    # Initialize exploitability analyzer with user's preference
    from jsanalyzer.analysis.exploitability_analyzer import get_exploitability_analyzer
    analyzer = get_exploitability_analyzer(strict_receivers=args.strict_receivers)
    
    print(f"Exploitability analysis enabled (strict_receivers={args.strict_receivers})")


# ============================================================
# Example 6: Wiring Call Graph for Reachability (Phase 1.4)
# ============================================================

def example_call_graph_integration():
    """
    Shows how to wire the call graph for reachability analysis.
    
    Add this after building the call graph:
    """
    
    from jsanalyzer.analysis.exploitability_analyzer import get_exploitability_analyzer
    from jsanalyzer.analysis.call_graph import CallGraph
    
    # Build call graph (existing code)
    call_graph = CallGraph()
    # ... populate call graph ...
    
    # NEW: Wire it into the exploitability analyzer
    analyzer = get_exploitability_analyzer()
    analyzer.set_call_graph(call_graph)
    
    print("Call graph integrated for reachability analysis")
    
    # Now when you assess exploitability, it will check reachability
    # and reduce confidence for findings in unreachable functions


# ============================================================
# Example 7: Wiring SymbolicExecutor (Phase 1.3)
# ============================================================

def example_symbolic_executor_integration():
    """
    Shows how to wire the symbolic executor.
    
    Add this after creating the symbolic executor:
    """
    
    from jsanalyzer.analysis.exploitability_analyzer import get_exploitability_analyzer
    from jsanalyzer.analysis.symbolic_executor import SymbolicExecutor
    
    # Create symbolic executor (existing code)
    symbolic_executor = SymbolicExecutor()
    
    # NEW: Wire it into the exploitability analyzer
    analyzer = get_exploitability_analyzer()
    analyzer.set_symbolic_executor(symbolic_executor)
    
    print("Symbolic executor integrated")
    
    # Future enhancement: The analyzer will use symbolic execution
    # to validate taint flows and sanitizer effectiveness


if __name__ == "__main__":
    print("Phase 1 Integration Examples")
    print("=" * 60)
    
    print("\n1. Basic Taint Engine Integration:")
    example_taint_engine_integration()
    
    print("\n2. Receiver-Type Gating:")
    example_receiver_gating()
    
    print("\n3. Sanitizer Effectiveness Validation:")
    example_sanitizer_validation()
    
    print("\n4. Complete Integration:")
    example_complete_integration()
    
    print("\n5. CLI Integration:")
    example_cli_integration()
    
    print("\n6. Call Graph Integration:")
    example_call_graph_integration()
    
    print("\n7. Symbolic Executor Integration:")
    example_symbolic_executor_integration()
