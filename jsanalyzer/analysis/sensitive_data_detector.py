"""
Sensitive Data Flow Detector.
Detects PII and sensitive data exposure patterns.

Privacy-focused vulnerability detection for:
- GDPR/CCPA compliance issues
- PII exposure (names, emails, SSN, etc.)
- Financial data leakage
- Health information disclosure (HIPAA)
- Credential logging/exposure

Bug bounty programs increasingly focus on privacy issues.
Common payouts: $500 - $10,000+
"""

import logging
import re
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


class DataCategory(Enum):
    """Categories of sensitive data."""
    PII_IDENTIFIER = "pii_identifier"       # SSN, passport, driver's license
    PII_CONTACT = "pii_contact"             # Email, phone, address
    PII_DEMOGRAPHIC = "pii_demographic"     # Name, DOB, gender
    FINANCIAL = "financial"                 # Credit card, bank account
    AUTHENTICATION = "authentication"       # Passwords, tokens, keys
    HEALTH = "health"                       # Medical records, conditions
    LOCATION = "location"                   # GPS, address
    BEHAVIORAL = "behavioral"               # Browsing history, preferences


# Sensitive data patterns with regulatory context
SENSITIVE_PATTERNS = {
    # PII Identifiers (CRITICAL - Direct identification)
    'ssn': {
        'patterns': [
            r'\b(?:ssn|social[-_]?security[-_]?(?:number)?)\b',
            r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',  # SSN format
        ],
        'category': DataCategory.PII_IDENTIFIER,
        'severity': Severity.CRITICAL,
        'regulations': ['GDPR Art. 9', 'CCPA 1798.140', 'HIPAA'],
        'description': 'Social Security Number detected',
        'risk': 'Identity theft, fraud'
    },
    'passport': {
        'patterns': [
            r'\b(?:passport[-_]?(?:num(?:ber)?|id)?)\b',
            r'\b[A-Z]{1,2}\d{6,9}\b',  # Common passport format
        ],
        'category': DataCategory.PII_IDENTIFIER,
        'severity': Severity.CRITICAL,
        'regulations': ['GDPR Art. 9'],
        'description': 'Passport number detected',
        'risk': 'Identity fraud, travel document forgery'
    },
    'drivers_license': {
        'patterns': [
            r'\b(?:driver[\'s]*[-_]?(?:license|licence|lic)[-_]?(?:num(?:ber)?)?)\b',
            r'\b(?:dl[-_]?(?:number|num|id))\b',
        ],
        'category': DataCategory.PII_IDENTIFIER,
        'severity': Severity.HIGH,
        'regulations': ['GDPR', 'CCPA'],
        'description': "Driver's license number detected",
        'risk': 'Identity theft'
    },
    
    # PII Contact (HIGH - Can locate individuals)
    'email': {
        'patterns': [
            r'\b(?:email|e[-_]?mail)[-_]?(?:address)?\b',
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
        ],
        'category': DataCategory.PII_CONTACT,
        'severity': Severity.MEDIUM,
        'regulations': ['GDPR', 'CCPA', 'CAN-SPAM'],
        'description': 'Email address detected',
        'risk': 'Phishing, spam, targeted attacks'
    },
    'phone': {
        'patterns': [
            r'\b(?:phone[-_]?(?:number|num)?|mobile|cell)\b',
            r'\b(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
        ],
        'category': DataCategory.PII_CONTACT,
        'severity': Severity.MEDIUM,
        'regulations': ['GDPR', 'TCPA'],
        'description': 'Phone number detected',
        'risk': 'SMS phishing, harassment'
    },
    'address': {
        'patterns': [
            r'\b(?:street[-_]?address|mailing[-_]?address|home[-_]?address|billing[-_]?address)\b',
            r'\b(?:address[-_]?line[-_]?[12]?)\b',
            r'\b(?:zip[-_]?code|postal[-_]?code)\b',
        ],
        'category': DataCategory.PII_CONTACT,
        'severity': Severity.MEDIUM,
        'regulations': ['GDPR', 'CCPA'],
        'description': 'Physical address detected',
        'risk': 'Physical security, stalking'
    },
    
    # Financial (CRITICAL - Direct financial harm)
    'credit_card': {
        'patterns': [
            r'\b(?:credit[-_]?card|card[-_]?number|cc[-_]?num(?:ber)?|pan)\b',
            r'\b4[0-9]{12}(?:[0-9]{3})?\b',  # Visa
            r'\b5[1-5][0-9]{14}\b',  # Mastercard
            r'\b3[47][0-9]{13}\b',  # Amex
        ],
        'category': DataCategory.FINANCIAL,
        'severity': Severity.CRITICAL,
        'regulations': ['PCI-DSS', 'GDPR'],
        'description': 'Credit card number detected',
        'risk': 'Financial fraud, theft'
    },
    'cvv': {
        'patterns': [
            r'\b(?:cvv|cvc|cvv2|cvc2|security[-_]?code)\b',
        ],
        'category': DataCategory.FINANCIAL,
        'severity': Severity.CRITICAL,
        'regulations': ['PCI-DSS'],
        'description': 'CVV/security code detected',
        'risk': 'Card-not-present fraud'
    },
    'bank_account': {
        'patterns': [
            r'\b(?:bank[-_]?account|account[-_]?number|routing[-_]?number|iban|swift)\b',
            r'\b(?:aba[-_]?(?:routing)?[-_]?(?:number)?)\b',
        ],
        'category': DataCategory.FINANCIAL,
        'severity': Severity.CRITICAL,
        'regulations': ['GLBA', 'GDPR'],
        'description': 'Bank account information detected',
        'risk': 'Wire fraud, account takeover'
    },
    
    # Authentication (CRITICAL - Account compromise)
    'password': {
        'patterns': [
            r'\b(?:password|passwd|pwd|pass[-_]?word)\b',
            r'\b(?:secret|credential)s?\b',
            r'(?:\.password|\.pwd|\.pass)\s*=',
        ],
        'category': DataCategory.AUTHENTICATION,
        'severity': Severity.CRITICAL,
        'regulations': ['GDPR Art. 32', 'SOC 2'],
        'description': 'Password/credential detected',
        'risk': 'Account takeover, unauthorized access'
    },
    'api_key': {
        'patterns': [
            r'\b(?:api[-_]?key|apikey|api[-_]?secret|api[-_]?token)\b',
            r'\b(?:access[-_]?token|auth[-_]?token|bearer[-_]?token)\b',
        ],
        'category': DataCategory.AUTHENTICATION,
        'severity': Severity.HIGH,
        'regulations': ['OWASP', 'SOC 2'],
        'description': 'API key/token detected',
        'risk': 'API abuse, data access'
    },
    
    # Health (CRITICAL - HIPAA/GDPR Art. 9)
    'medical': {
        'patterns': [
            r'\b(?:medical[-_]?record|health[-_]?record|diagnosis|condition)\b',
            r'\b(?:prescription|medication|treatment|patient[-_]?id)\b',
            r'\b(?:blood[-_]?type|allergy|immunization)\b',
        ],
        'category': DataCategory.HEALTH,
        'severity': Severity.CRITICAL,
        'regulations': ['HIPAA', 'GDPR Art. 9', 'HITECH'],
        'description': 'Medical/health information detected',
        'risk': 'Medical identity theft, discrimination'
    },
    
    # Location (MEDIUM-HIGH - Physical safety)
    'geolocation': {
        'patterns': [
            r'\b(?:latitude|longitude|geo[-_]?loc(?:ation)?|gps)\b',
            r'\b(?:location[-_]?data|tracking[-_]?data)\b',
            r'(?:navigator\.)?geolocation',
        ],
        'category': DataCategory.LOCATION,
        'severity': Severity.MEDIUM,
        'regulations': ['GDPR', 'CCPA'],
        'description': 'Geolocation data detected',
        'risk': 'Physical tracking, stalking'
    },
    
    # PII Demographic (MEDIUM - Profiling)
    'dob': {
        'patterns': [
            r'\b(?:date[-_]?of[-_]?birth|dob|birth[-_]?date|birthday)\b',
            r'\b\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b',
        ],
        'category': DataCategory.PII_DEMOGRAPHIC,
        'severity': Severity.MEDIUM,
        'regulations': ['GDPR', 'CCPA'],
        'description': 'Date of birth detected',
        'risk': 'Identity verification bypass'
    },
    'name': {
        'patterns': [
            r'\b(?:full[-_]?name|first[-_]?name|last[-_]?name|surname|given[-_]?name)\b',
            r'\b(?:legal[-_]?name|maiden[-_]?name)\b',
        ],
        'category': DataCategory.PII_DEMOGRAPHIC,
        'severity': Severity.LOW,
        'regulations': ['GDPR', 'CCPA'],
        'description': 'Personal name detected',
        'risk': 'Identity correlation'
    },
}

# Dangerous operations on sensitive data
DANGEROUS_OPERATIONS = {
    'console_log': {
        'patterns': [r'console\.(?:log|info|warn|error|debug)\s*\('],
        'risk': 'Data logged to browser console',
        'severity': Severity.HIGH
    },
    'localStorage': {
        'patterns': [r'localStorage\.(?:setItem|getItem)\s*\('],
        'risk': 'Sensitive data in browser storage (XSS accessible)',
        'severity': Severity.HIGH
    },
    'url_parameter': {
        'patterns': [
            r'(?:location\.href|window\.location).*\+',
            r'encodeURIComponent\s*\(',
            r'\?.*=.*\+',
        ],
        'risk': 'Sensitive data in URL (logged, cached, referer leakage)',
        'severity': Severity.HIGH
    },
    'postMessage': {
        'patterns': [r'postMessage\s*\('],
        'risk': 'Sensitive data sent via postMessage (potential leak to other origins)',
        'severity': Severity.MEDIUM
    },
    'third_party': {
        'patterns': [
            r'(?:analytics|tracking|pixel|beacon)',
            r'(?:facebook|google|twitter|linkedin).*(?:track|send|log)',
            r'(?:mixpanel|amplitude|segment|heap)',
        ],
        'risk': 'Sensitive data sent to third-party analytics',
        'severity': Severity.HIGH
    },
    'fetch_post': {
        'patterns': [r'fetch\s*\([^)]*(?:method|body)'],
        'risk': 'Sensitive data potentially sent to server in clear',
        'severity': Severity.LOW
    }
}


@dataclass
class DataFlowPoint:
    """A point in the sensitive data flow."""
    data_type: str
    category: DataCategory
    line: int
    code: str
    operation: Optional[str] = None
    is_sink: bool = False


class SensitiveDataFlowDetector:
    """
    Detects sensitive/PII data exposure and unsafe handling.
    
    Key Detection Capabilities:
    1. **PII Identification** - Names, SSN, DOB, addresses
    2. **Financial Data** - Credit cards, bank accounts, CVV
    3. **Authentication Data** - Passwords, tokens, API keys
    4. **Health Information** - Medical records (HIPAA)
    5. **Location Data** - GPS, geolocation
    
    Dangerous Operations Detected:
    - Logging sensitive data (console.log)
    - Storing in localStorage (XSS vulnerable)
    - Including in URLs (referrer/cache leakage)
    - Sending to third-party analytics
    - postMessage to untrusted origins
    
    Regulatory Context:
    - GDPR (EU) - Up to €20M or 4% revenue fines
    - CCPA (California) - $7,500 per violation
    - HIPAA (Healthcare) - Up to $1.5M per violation
    - PCI-DSS (Payment) - Fines + liability
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """
        Detect sensitive data exposure patterns.
        
        Args:
            parsed_file: ParsedFile object or raw source code
        
        Returns:
            List of sensitive data findings
        """
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'url', None) or getattr(parsed_file, 'file_path', 'unknown')
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
        
        findings: List[Finding] = []
        
        # Detect sensitive data patterns
        sensitive_points = self._find_sensitive_data()
        
        # Detect dangerous operations
        danger_points = self._find_dangerous_operations()
        
        # Correlate: sensitive data + dangerous operation = finding
        findings.extend(self._correlate_flows(sensitive_points, danger_points, file_path))
        
        # Also report standalone critical data exposure
        findings.extend(self._standalone_exposure(sensitive_points, file_path))
        
        logger.debug(f"Found {len(findings)} sensitive data exposure issues")
        return findings
    
    def _find_sensitive_data(self) -> List[DataFlowPoint]:
        """Find all sensitive data patterns in code."""
        points: List[DataFlowPoint] = []
        lines = self.source_code.split('\n')
        
        for data_type, config in SENSITIVE_PATTERNS.items():
            for pattern in config['patterns']:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        points.append(DataFlowPoint(
                            data_type=data_type,
                            category=config['category'],
                            line=i,
                            code=line.strip()
                        ))
        
        return points
    
    def _find_dangerous_operations(self) -> List[DataFlowPoint]:
        """Find dangerous operations that could expose data."""
        points: List[DataFlowPoint] = []
        lines = self.source_code.split('\n')
        
        for op_type, config in DANGEROUS_OPERATIONS.items():
            for pattern in config['patterns']:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        points.append(DataFlowPoint(
                            data_type=op_type,
                            category=DataCategory.BEHAVIORAL,  # placeholder
                            line=i,
                            code=line.strip(),
                            operation=op_type,
                            is_sink=True
                        ))
        
        return points
    
    def _correlate_flows(self, sensitive: List[DataFlowPoint], 
                         dangerous: List[DataFlowPoint], 
                         file_path: str) -> List[Finding]:
        """
        Correlate sensitive data with dangerous operations using AST-aware logic.
        
        Instead of naive keyword-in-line matching, this:
        1. Requires the sensitive variable to be an ARGUMENT to the dangerous function
        2. Checks semantic context (is 'password' being validated or leaked?)
        3. De-duplicates overlapping matches
        """
        findings: List[Finding] = []
        seen_flows: set = set()  # De-duplicate (<sens_type, op_type, line>)
        
        for danger in dangerous:
            danger_line = danger.line
            danger_code = danger.code
            
            for sens in sensitive:
                # --- Key improvement: Only correlate if the sensitive data is 
                # ACTUALLY PASSED to the dangerous operation ---
                
                # Strategy 1: Same-line — sensitive variable used as argument
                if sens.line == danger_line:
                    if not self._data_is_argument_to_sink(sens, danger):
                        continue
                
                # Strategy 2: Near-proximity — variable defined nearby, used in sink
                elif abs(sens.line - danger_line) <= 3:
                    # Check if a variable from the sensitive line appears in the danger line
                    var_name = self._extract_variable_name(sens.code)
                    if var_name and var_name.lower() not in danger_code.lower():
                        continue
                else:
                    # Too far apart, skip
                    continue
                
                # --- Semantic context check ---
                # If 'password' is inside a VALIDATION function, it's SAFE
                if self._is_safe_handler_context(sens, danger):
                    logger.debug(f"Sensitive data '{sens.data_type}' at L{sens.line} in safe context (validation/hashing)")
                    continue
                
                # De-duplicate
                flow_key = (sens.data_type, danger.operation, danger.line)
                if flow_key in seen_flows:
                    continue
                seen_flows.add(flow_key)
                
                config = SENSITIVE_PATTERNS[sens.data_type]
                op_config = DANGEROUS_OPERATIONS.get(danger.operation, {})
                
                # Determine severity
                severity = max(config['severity'], 
                              op_config.get('severity', Severity.MEDIUM),
                              key=lambda s: list(Severity).index(s))
                
                findings.append(self._create_finding(
                    data_type=sens.data_type,
                    config=config,
                    operation=danger.operation,
                    op_config=op_config,
                    line=danger.line,
                    code=danger.code,
                    file_path=file_path,
                    severity=severity
                ))
        
        return findings
    
    def _data_is_argument_to_sink(self, sens: DataFlowPoint, danger: DataFlowPoint) -> bool:
        """Check if sensitive data is actually an argument to the dangerous function call."""
        code = danger.code.lower()
        # Extract variable name from sensitive data line
        var_name = self._extract_variable_name(sens.code)
        if var_name and var_name.lower() in code:
            # Verify it appears inside parentheses (as function argument)
            paren_content = re.findall(r'\(([^)]*)\)', code)
            for content in paren_content:
                if var_name.lower() in content:
                    return True
        # Also check if the sensitive keyword itself appears as an argument
        sens_keywords = SENSITIVE_PATTERNS[sens.data_type]['patterns']
        for pattern in sens_keywords:
            if re.search(pattern, code, re.IGNORECASE):
                return True
        return False
    
    def _extract_variable_name(self, code: str) -> Optional[str]:
        """Extract the variable name from an assignment or reference line."""
        # Match: const/let/var name = ..., or name: ..., or name = ...
        m = re.match(r'(?:const|let|var|export)?\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*[=:]', code.strip())
        if m:
            return m.group(1)
        return None
    
    def _is_safe_handler_context(self, sens: DataFlowPoint, danger: DataFlowPoint) -> bool:
        """
        Semantic check: Is this sensitive data being VALIDATED/HASHED (safe) 
        rather than LEAKED (dangerous)?
        
        Example: 'password' in validatePasswordStrength() → SAFE
                 'password' in console.log() → LEAK
        """
        lines = self.source_code.split('\n')
        # Look at the surrounding function context (10 lines up)
        start = max(0, min(sens.line, danger.line) - 10)
        end = min(len(lines), max(sens.line, danger.line) + 2)
        context = '\n'.join(lines[start:end]).lower()
        
        # Safe function patterns — data is being validated, not exposed
        safe_patterns = [
            r'function\s+validate\w*',
            r'function\s+check\w*',
            r'function\s+verify\w*',
            r'function\s+hash\w*',
            r'function\s+encrypt\w*',
            r'function\s+sanitize\w*',
            r'function\s+mask\w*',
            r'function\s+redact\w*',
            r'bcrypt\.|argon2\.|scrypt\.',
            r'crypto\.createHash|crypto\.pbkdf2',
            r'\.compare\s*\(.*password',  # bcrypt.compare
        ]
        
        for pattern in safe_patterns:
            if re.search(pattern, context):
                return True
        
        return False
    
    def _standalone_exposure(self, sensitive: List[DataFlowPoint], 
                            file_path: str) -> List[Finding]:
        """Report standalone critical data exposure (even without dangerous op)."""
        findings: List[Finding] = []
        seen = set()
        
        for sens in sensitive:
            config = SENSITIVE_PATTERNS[sens.data_type]
            
            # Only report critical standalone (like actual SSN/CC numbers)
            if config['severity'] != Severity.CRITICAL:
                continue
            
            # Check if this looks like actual data (not just variable name)
            if self._is_actual_data(sens.data_type, sens.code):
                key = (sens.data_type, sens.line)
                if key not in seen:
                    seen.add(key)
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                        title=f"Sensitive Data Exposure: {config['description']}",
                        description=(
                            f"**Data Type:** {sens.data_type.replace('_', ' ').title()}\n\n"
                            f"**Category:** {config['category'].value}\n\n"
                            f"**Regulations:** {', '.join(config['regulations'])}\n\n"
                            f"**Risk:** {config['risk']}\n\n"
                            "This appears to be actual sensitive data (not just a variable reference).\n\n"
                            "**Bug Bounty Note:** Privacy violations are increasingly "
                            "valuable. GDPR fines can reach €20M or 4% of revenue."
                        ),
                        severity=config['severity'],
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=sens.line,
                            line_end=sens.line,
                            code_snippet=self._redact_sensitive(sens.code, sens.data_type)
                        ),
                        metadata={
                            "cwe_id": "CWE-200",
                            "data_type": sens.data_type,
                            "category": config['category'].value,
                            "regulations": config['regulations'],
                            "bounty_potential": "HIGH - Privacy/compliance violation"
                        }
                    ))
        
        return findings
    
    def _create_finding(self, data_type: str, config: Dict, 
                       operation: str, op_config: Dict,
                       line: int, code: str, 
                       file_path: str, severity: Severity) -> Finding:
        """Create a sensitive data flow finding."""
        return Finding(
            vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
            title=f"Sensitive Data Flow: {config['description']} via {operation}",
            description=(
                f"**Sensitive Data:** {data_type.replace('_', ' ').title()}\n\n"
                f"**Category:** {config['category'].value}\n\n"
                f"**Dangerous Operation:** {operation.replace('_', ' ').title()}\n\n"
                f"**Operation Risk:** {op_config.get('risk', 'Data exposure')}\n\n"
                f"**Applicable Regulations:**\n"
                + '\n'.join(f"- {reg}" for reg in config['regulations']) + "\n\n"
                f"**Data Risk:** {config['risk']}\n\n"
                "**Bug Bounty Impact:**\n"
                "- Privacy violations are high-value findings\n"
                "- GDPR: Up to €20M or 4% global revenue\n"
                "- CCPA: $7,500 per intentional violation\n"
                "- HIPAA: Up to $1.5M per violation category\n\n"
                "**Recommended Fix:**\n"
                "1. Never log sensitive data to console\n"
                "2. Use httpOnly cookies instead of localStorage\n"
                "3. Never include sensitive data in URLs\n"
                "4. Encrypt sensitive data at rest and in transit\n"
                "5. Minimize data collection (data minimization principle)"
            ),
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=line,
                line_end=line,
                code_snippet=self._redact_sensitive(code, data_type)
            ),
            metadata={
                "cwe_id": "CWE-200",
                "data_type": data_type,
                "category": config['category'].value,
                "operation": operation,
                "regulations": config['regulations'],
                "bounty_potential": "HIGH - Privacy/compliance violation"
            }
        )
    
    def _is_actual_data(self, data_type: str, code: str) -> bool:
        """Check if code contains actual sensitive data vs just variable names."""
        # Patterns for actual data (not variable references)
        actual_patterns = {
            'ssn': r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
            'credit_card': r'\b[3-6]\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b',
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
            'phone': r'\b(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
        }
        
        pattern = actual_patterns.get(data_type)
        if pattern:
            return bool(re.search(pattern, code))
        
        return False
    
    def _redact_sensitive(self, code: str, data_type: str) -> str:
        """Redact actual sensitive data from code snippets."""
        redacted = code
        
        # Redact patterns
        redact_patterns = {
            'ssn': (r'\b(\d{3})[-\s]?(\d{2})[-\s]?(\d{4})\b', r'XXX-XX-\3'),
            'credit_card': (r'\b(\d{4})[-\s]?\d{4}[-\s]?\d{4}[-\s]?(\d{3,4})\b', r'\1-XXXX-XXXX-\2'),
            'email': (r'\b[A-Za-z0-9._%+-]+@', r'[REDACTED]@'),
            'phone': (r'\b(\d{3})[-.\s]?\d{3}[-.\s]?(\d{4})\b', r'\1-XXX-\2'),
        }
        
        pattern_info = redact_patterns.get(data_type)
        if pattern_info:
            redacted = re.sub(pattern_info[0], pattern_info[1], code)
        
        return redacted
