"""
QUICK START: Using the Claude-Style Engine

This guide shows how to integrate the new LLM-style semantic reasoning into your scans.
"""

# 1. BASIC INTEGRATION - Enhance existing scans with semantic understanding

from jsanalyzer.analysis.claude_style_engine import ClaudeStyleEngine

# Initialize the semantic engine
semantic_engine = ClaudeStyleEngine(enable_parallel=True, max_workers=4)

# Analyze a JavaScript file with semantic understanding
def enhanced_scan(file_path, content, traditional_findings=None):
    """Perform semantic-enhanced security scan"""
    
    # Run Claude-style analysis
    claude_result = semantic_engine.analyze_file(
        file_path=file_path,
        content=content,
        traditional_findings=traditional_findings  # Optional: enhance existing findings
    )
    
    # Results include:
    # - claude_result.semantic_findings: Enhanced findings with semantic context
    # - claude_result.business_logic_findings: Pure business logic vulnerabilities  
    # - claude_result.contextual_scores: Sophisticated confidence scores
    # - claude_result.analysis_summary: Semantic analysis insights
    
    return claude_result

# 2. SEMANTIC INSIGHTS - Access the reasoning components separately

# Function intent classification
from jsanalyzer.analysis.intent_classifier import IntentClassifier
intent_classifier = IntentClassifier()

function_intent = intent_classifier.classify_function_intent(
    function_name="processPayment",
    parameters=["amount", "userId", "cardToken"],
    function_body="validateAmount(amount); chargeCard(cardToken, amount);"
)
# Result: FunctionIntent(intent_label='payment', confidence=0.9, ...)

# Variable semantic classification  
from jsanalyzer.analysis.variable_semantics import VariableSemantics
variable_semantics = VariableSemantics()

var_meaning = variable_semantics.classify_variable(
    var_name="totalAmount",
    assignment_context={'assignment_type': 'form_input'},
    dataflow_context={'sources': ['user_form'], 'taint_types': ['user_input']}
)
# Result: VariableSemantic(semantic_label='payment_amount', confidence=0.85, risk_level='critical', ...)

# Business logic reasoning
from jsanalyzer.analysis.business_logic_reasoner import BusinessLogicReasoner
business_reasoner = BusinessLogicReasoner()

business_findings = business_reasoner.analyze_business_logic(
    function_data={
        'name': 'processPayment',
        'params': ['amount', 'userId'], 
        'body': 'chargeCard(amount);',  # No auth check!
        'variables': [{'name': 'amount'}, {'name': 'userId'}],
        'function_calls': ['chargeCard']
    },
    context={'taint_analysis': {'tainted_variables': ['amount']}}
)
# Result: [BusinessLogicFinding(vulnerability_class=AUTHORIZATION_BYPASS, severity='critical', ...)]

# 3. CONFIDENCE SCORING - Sophisticated evidence combination

from jsanalyzer.analysis.context_scorer import ContextScorer
context_scorer = ContextScorer()

confidence_score = context_scorer.score_finding(
    finding_data={
        'id': 'xss_001',
        'vulnerability_type': 'xss', 
        'base_confidence': 0.6,
        'location': {'file_path': 'app.js', 'code_line': 'innerHTML = userInput;'}
    },
    semantic_context={
        'function_intent': function_intent,
        'variable_semantics': [var_meaning]
    },
    business_context={
        'business_findings': business_findings
    },
    dataflow_context={
        'taint_flows': [{'source': 'userInput', 'sink': 'innerHTML', 'complete_flow': True}]
    }
)
# Result: ContextualScore(final_confidence=0.87, confidence_level=HIGH, reasoning=[...])

# 4. FULL PIPELINE EXAMPLE - Complete semantic scan

def complete_semantic_scan(file_path, js_content):
    """Complete example of semantic-enhanced scanning"""
    
    print(f"🧠 Starting Claude-style analysis of {file_path}")
    
    # Run semantic analysis
    result = semantic_engine.analyze_file(file_path, js_content)
    
    print(f"📊 Analyzed {result.analyzed_functions}/{result.total_functions} functions")
    print(f"⏱️  Completed in {result.execution_time:.2f}s")
    
    # Show semantic insights
    summary = result.analysis_summary
    print(f"\n🎯 Function Intent Distribution:")
    for intent, count in summary.get('intent_distribution', {}).items():
        print(f"   {intent}: {count} functions")
    
    print(f"\n🏷️  Variable Semantic Categories:")
    for semantic, count in summary.get('semantic_distribution', {}).items():
        if count > 0:
            print(f"   {semantic}: {count} variables")
    
    # Show high-confidence findings
    high_conf_findings = [
        score for score in result.contextual_scores 
        if score.final_confidence > 0.7
    ]
    
    print(f"\n🔍 High-Confidence Findings ({len(high_conf_findings)}):")
    for score in high_conf_findings[:5]:  # Show top 5
        print(f"   {score.vulnerability_type}: {score.final_confidence:.2f} confidence")
        print(f"      Reasoning: {score.reasoning[0] if score.reasoning else 'N/A'}")
    
    # Show business logic issues
    critical_business = [
        bf for bf in result.business_logic_findings 
        if bf.severity == 'critical'
    ]
    
    if critical_business:
        print(f"\n⚠️  Critical Business Logic Issues ({len(critical_business)}):")
        for bf in critical_business[:3]:  # Show top 3
            print(f"   {bf.vulnerability_class.value}: {bf.description}")
            print(f"      Impact: {bf.business_impact}")
    
    return result

# 5. COMMAND LINE USAGE

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python claude_integration.py <js_file>")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Run semantic scan
    result = complete_semantic_scan(file_path, content)
    
    # Export results
    import json
    output_file = f"{file_path}_claude_analysis.json"
    
    # Convert to serializable format
    export_data = {
        'file_path': result.file_path,
        'functions_analyzed': result.analyzed_functions,
        'execution_time': result.execution_time,
        'semantic_findings': result.semantic_findings,
        'business_findings': [
            {
                'vulnerability_class': bf.vulnerability_class.value,
                'description': bf.description,
                'severity': bf.severity,
                'confidence': bf.confidence,
                'business_impact': bf.business_impact,
                'evidence': bf.evidence
            }
            for bf in result.business_logic_findings
        ],
        'confidence_scores': [
            {
                'finding_id': cs.finding_id,
                'vulnerability_type': cs.vulnerability_type,
                'final_confidence': cs.final_confidence,
                'confidence_level': cs.confidence_level.value,
                'reasoning': cs.reasoning
            }
            for cs in result.contextual_scores
        ],
        'analysis_summary': result.analysis_summary
    }
    
    with open(output_file, 'w') as f:
        json.dump(export_data, f, indent=2)
    
    print(f"\n💾 Semantic analysis results saved to: {output_file}")

# 6. INTEGRATION WITH EXISTING SCANNER

def integrate_with_existing_scanner():
    """Example of integrating with the existing JSAnalyzer scanner"""
    
    # Existing scanner code
    from jsanalyzer.scanner import Scanner
    from jsanalyzer.analysis.claude_style_engine import ClaudeStyleEngine
    
    # Initialize both engines
    traditional_scanner = Scanner()
    semantic_engine = ClaudeStyleEngine()
    
    def enhanced_scan_file(file_path):
        # Run traditional scan first
        traditional_results = traditional_scanner.scan_file(file_path)
        
        # Read file content
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Run semantic enhancement
        semantic_results = semantic_engine.analyze_file(
            file_path=file_path,
            content=content,
            traditional_findings=traditional_results.get('findings', [])
        )
        
        # Combine results
        return {
            'traditional_findings': traditional_results,
            'semantic_analysis': semantic_results,
            'enhanced_findings': semantic_results.semantic_findings,
            'business_logic_issues': semantic_results.business_logic_findings,
            'contextual_confidence': semantic_results.contextual_scores
        }
    
    return enhanced_scan_file

# USAGE EXAMPLES:

# Example 1: Basic semantic scan
# result = complete_semantic_scan("app.js", js_code)

# Example 2: Enhanced existing scan  
# enhanced_scanner = integrate_with_existing_scanner()
# results = enhanced_scanner("vulnerable_app.js")

# Example 3: Individual component usage
# intent = intent_classifier.classify_function_intent("processPayment", ["amount"], "charge(amount)")
# semantic = variable_semantics.classify_variable("userAmount", assignment_context, dataflow_context)