"""
Payment Flow Vulnerability Detector.

Detects client-side payment manipulation vulnerabilities - HIGH VALUE bounties ($5,000-$50,000+).

Categories:
1. Price manipulation in JavaScript
2. Discount/coupon bypass
3. Quantity manipulation
4. Currency confusion
5. Free trial bypass
6. Subscription tier spoofing
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


@dataclass
class PaymentIssue:
    """Represents a payment flow vulnerability."""
    issue_type: str
    line: int
    code: str
    severity: str
    value_found: Optional[str] = None


class PaymentFlowDetector:
    """
    Detects payment and pricing vulnerabilities in JavaScript.
    
    EXTREMELY HIGH VALUE for bug bounties:
    - Price manipulation = direct financial loss
    - Often $5,000-$50,000+ payouts
    - Most programs have special "financial impact" multipliers
    """
    
    PAYMENT_PATTERNS = {
        "price_calculation": {
            "patterns": [
                # Price calculations in JS
                r'(?:price|cost|amount|total|subtotal)\s*=\s*[^;]+\*\s*(?:quantity|qty|count)',
                r'(?:price|cost|amount|total|subtotal)\s*=\s*(?:base|unit)(?:Price|Cost)\s*\*',
                r'(?:price|cost|amount|total)\s*[\+\-\*]=',
                r'calculate(?:Price|Total|Cost|Amount)\s*\(',
                r'getPrice\s*\([^)]*\)',
                r'(?:price|amount|total):\s*(?:parseFloat|parseInt|Number)\s*\(',
            ],
            "severity": "CRITICAL",
            "description": "Price calculation performed in client-side JavaScript"
        },
        "discount_logic": {
            "patterns": [
                r'discount\s*=\s*[^;]+',
                r'apply(?:Discount|Coupon|Promo)\s*\(',
                r'(?:discount|coupon|promo)(?:Code|Percent|Amount)\s*[=:]',
                r'(?:price|total)\s*\*\s*\(\s*1\s*-\s*(?:discount|couponValue)',
                r'validate(?:Coupon|Discount|Promo)\s*\(',
                r'couponCode\s*===?\s*[\'"][^\'"]+[\'"]',
                r'(?:free|trial|promo)\s*:\s*true',
            ],
            "severity": "CRITICAL",
            "description": "Discount/coupon logic in client-side code"
        },
        "quantity_handling": {
            "patterns": [
                r'quantity\s*=\s*(?:parseInt|Number)\s*\([^)]*\)',
                r'(?:qty|quantity|count)\s*[=:]\s*[^,}]+',
                r'setQuantity\s*\(',
                r'updateQuantity\s*\(',
                r'(?:quantity|qty)\s*>\s*0\s*\?',  # Client-side validation only
                r'maxQuantity\s*[=:]\s*\d+',
                r'minQuantity\s*[=:]\s*\d+',
            ],
            "severity": "HIGH",
            "description": "Quantity handling in frontend code"
        },
        "currency_handling": {
            "patterns": [
                r'currency\s*[=:]\s*[\'"][A-Z]{3}[\'"]',
                r'exchangeRate\s*[=:]\s*[\d.]+',
                r'convertCurrency\s*\(',
                r'(?:from|to)Currency\s*[=:]',
                r'currencyMultiplier\s*[=:]',
            ],
            "severity": "HIGH",
            "description": "Currency conversion in client-side code"
        },
        "subscription_tier": {
            "patterns": [
                r'(?:tier|plan|subscription)\s*[=:]\s*[\'"](?:free|basic|pro|premium|enterprise)[\'"]',
                r'setPlan\s*\([\'"](?:free|basic|pro|premium|enterprise)[\'"]',
                r'(?:isPremium|isPro|isEnterprise)\s*[=:]\s*(?:true|false)',
                r'subscriptionLevel\s*[=:]\s*\d+',
                r'unlockPremium\s*\(',
                r'activateSubscription\s*\(',
            ],
            "severity": "HIGH",
            "description": "Subscription tier logic in frontend"
        },
        "trial_bypass": {
            "patterns": [
                r'trialExpir(?:y|es|ed)\s*[=:]',
                r'(?:is|has)Trial\s*[=:]\s*(?:true|false)',
                r'trialDays(?:Left|Remaining)\s*[=:]',
                r'startTrial\s*\(',
                r'extendTrial\s*\(',
                r'trial(?:Start|End)Date\s*[=:]',
                r'(?:free)?[Tt]rial\s*===?\s*true',
            ],
            "severity": "HIGH",
            "description": "Trial period logic in client-side code"
        },
        "payment_gateway": {
            "patterns": [
                r'stripe\.(?:createToken|confirmPayment|handleCardPayment)',
                r'paypal\.(?:Buttons|checkout)',
                r'braintree\.(?:client|dropin)',
                r'(?:create|process)Payment\s*\([^)]*(?:amount|price)',
                r'paymentIntent\s*[=:]',
                r'chargeAmount\s*[=:]',
            ],
            "severity": "MEDIUM",
            "description": "Payment gateway integration point"
        },
        "hardcoded_price": {
            "patterns": [
                r'(?:price|cost|amount)\s*[=:]\s*(?:\d+\.?\d*)',
                r'(?:PRICE|COST|AMOUNT)_\w+\s*=\s*\d+',
                r'productPrice\s*:\s*\d+',
                r'[\'"]\$?\d+\.?\d*[\'"].*(?:price|cost)',
            ],
            "severity": "MEDIUM",
            "description": "Hardcoded price value (may be manipulable)"
        },
    }
    
    # API endpoints that handle payments
    PAYMENT_API_PATTERNS = [
        r'/api/(?:v\d+/)?(?:payment|checkout|order|purchase)',
        r'/api/(?:v\d+/)?(?:cart|basket)',
        r'/api/(?:v\d+/)?(?:subscription|billing)',
        r'/api/(?:v\d+/)?(?:coupon|discount|promo)',
        r'checkout\.(?:create|process|submit)',
    ]
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect payment flow vulnerabilities."""
        # Handle ParsedFile or string
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
        
        # PATCH #7: AST-based early exit instead of text heuristic
        # Parse the AST and look for payment-related identifiers/strings
        ast = self.parser.parse(self.source_code, tolerant=True)
        if ast is None:
            return []
        
        has_payment_signals = False
        payment_idents = {'price', 'payment', 'checkout', 'cart', 'order',
                         'subscription', 'discount', 'coupon', 'billing',
                         'stripe', 'paypal', 'amount', 'total', 'charge'}
        for node in self.parser.walk(ast):
            if node.type in ('identifier', 'Identifier', 'property_identifier'):
                name = (self.parser.get_node_text(node) or '').lower()
                if name in payment_idents:
                    has_payment_signals = True
                    break
            elif node.type in ('string', 'String', 'template_string'):
                val = (self.parser.get_node_text(node) or '').lower()
                if any(kw in val for kw in payment_idents):
                    has_payment_signals = True
                    break
        
        if not has_payment_signals:
            return []
        
        issues = self._find_payment_issues(file_path)
        return [self._create_finding(issue, file_path) for issue in issues]
    
    def _find_payment_issues(self, file_path: str) -> List[PaymentIssue]:
        """Find all payment flow vulnerabilities."""
        issues: List[PaymentIssue] = []
        lines = self.source_code.split('\n')
        seen_lines = set()
        
        for issue_type, config in self.PAYMENT_PATTERNS.items():
            for pattern in config["patterns"]:
                try:
                    for match in re.finditer(pattern, self.source_code, re.IGNORECASE | re.MULTILINE):
                        line_num = self.source_code[:match.start()].count('\n') + 1
                        
                        # Deduplicate
                        key = f"{issue_type}:{line_num}"
                        if key in seen_lines:
                            continue
                        seen_lines.add(key)
                        
                        # Get code context
                        start = max(0, line_num - 2)
                        end = min(len(lines), line_num + 3)
                        code_context = '\n'.join(lines[start:end])
                        
                        # Skip if in comments
                        if self._is_in_comment(code_context, match.group()):
                            continue
                        
                        issues.append(PaymentIssue(
                            issue_type=issue_type,
                            line=line_num,
                            code=code_context,
                            severity=config["severity"],
                            value_found=match.group()
                        ))
                except re.error as e:
                    logger.warning(f"Regex error in pattern: {e}")
        
        # Also find payment API endpoints
        for pattern in self.PAYMENT_API_PATTERNS:
            try:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    
                    key = f"payment_api:{line_num}"
                    if key in seen_lines:
                        continue
                    seen_lines.add(key)
                    
                    start = max(0, line_num - 1)
                    end = min(len(lines), line_num + 2)
                    code_context = '\n'.join(lines[start:end])
                    
                    issues.append(PaymentIssue(
                        issue_type="payment_api",
                        line=line_num,
                        code=code_context,
                        severity="HIGH",
                        value_found=match.group()
                    ))
            except re.error:
                pass
        
        return issues
    
    def _is_in_comment(self, context: str, match: str) -> bool:
        """Check if the match is inside a comment."""
        for line in context.split('\n'):
            if match in line:
                stripped = line.strip()
                if stripped.startswith('//') or stripped.startswith('*') or stripped.startswith('/*'):
                    return True
        return False
    
    def _create_finding(self, issue: PaymentIssue, file_path: str) -> Finding:
        """Create a Finding from a payment issue."""
        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW
        }
        
        titles = {
            "price_calculation": "💰 Price Manipulation: Client-Side Price Calculation",
            "discount_logic": "💰 Payment Bypass: Discount/Coupon Logic in Frontend",
            "quantity_handling": "💰 Price Manipulation: Quantity Handling Client-Side",
            "currency_handling": "💰 Currency Confusion: Exchange Rate in Frontend",
            "subscription_tier": "💰 Subscription Bypass: Tier Logic in JavaScript",
            "trial_bypass": "💰 Trial Bypass: Trial Period Logic Client-Side",
            "payment_gateway": "💳 Payment Gateway Integration Point",
            "hardcoded_price": "💰 Hardcoded Price Value (Potential Manipulation)",
            "payment_api": "💳 Payment API Endpoint Discovered",
        }
        
        bounty_tips = {
            "price_calculation": """**Exploitation Steps:**
1. Open browser DevTools → Network tab
2. Add item to cart and intercept the checkout request
3. Modify the `price` or `amount` field in the request
4. Try: negative prices, zero prices, decimal manipulation (19.99 → 0.01)
5. Check if server recalculates or trusts client value

**High-Value Tests:**
- Change price from $100 to $0.01
- Change price to negative (get credit?)
- Change currency code while keeping low number""",
            
            "discount_logic": """**Exploitation Steps:**
1. Intercept apply-coupon request
2. Try: 100% discount codes, negative discounts (get paid?)
3. Apply coupon multiple times
4. Use expired coupon codes
5. Brute force coupon format

**High-Value Tests:**
- DISCOUNT100, PROMO100, FREE100
- Apply discount to already-discounted items
- Stack multiple discounts""",
            
            "quantity_handling": """**Exploitation Steps:**
1. Add item to cart with quantity=1
2. Intercept checkout request
3. Modify quantity to: 0, -1, 9999999, 0.0001
4. Check if server validates quantity vs. inventory

**High-Value Tests:**
- Negative quantity (refund exploit?)
- Fractional quantity
- Quantity larger than inventory""",
            
            "subscription_tier": """**Exploitation Steps:**
1. Find subscription status in localStorage/cookies
2. Modify tier from "free" to "enterprise"
3. Access premium features
4. Check if API validates subscription server-side

**High-Value Tests:**
- Change plan ID to highest tier
- Modify subscription end date
- Set isPremium to true""",
        }
        
        config = self.PAYMENT_PATTERNS.get(issue.issue_type, {})
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
            title=titles.get(issue.issue_type, "Payment Flow Vulnerability"),
            description=f"{config.get('description', 'Payment logic vulnerability detected')}\n\n**Code:**\n```javascript\n{issue.code}\n```",
            severity=severity_map.get(issue.severity, Severity.HIGH),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=issue.line,
                line_end=issue.line + 5,
                code_snippet=issue.code
            ),
            metadata={
                "vuln_subtype": "payment_manipulation",
                "issue_type": issue.issue_type,
                "value_found": issue.value_found,
                "bounty_tip": bounty_tips.get(issue.issue_type, "Test for price/quantity manipulation"),
                "estimated_bounty": "$5,000 - $50,000+ (financial impact)",
                "priority": "HIGH - Direct financial impact"
            }
        )
        
        # Add gate results
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: Payment Pattern Detection",
            passed=True,
            score=0.95,
            details=f"Payment pattern detected: {issue.issue_type}",
            evidence={"pattern_type": issue.issue_type, "value": issue.value_found}
        ))
        
        return finding
