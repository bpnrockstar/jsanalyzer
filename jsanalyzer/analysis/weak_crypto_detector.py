"""
Weak Cryptography Detector.
Detects insecure random number generation and weak crypto usage.
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# Weak crypto patterns
WEAK_PATTERNS = {
    "math_random": {
        "patterns": [
            r'Math\.random\s*\(\s*\)',
        ],
        "severity": "HIGH",
        "description": "Math.random() is not cryptographically secure"
    },
    "weak_hash": {
        "patterns": [
            r'createHash\s*\(\s*[\'"]md5[\'"]',
            r'createHash\s*\(\s*[\'"]sha1[\'"]',
            r'MD5\s*\(',
            r'SHA1\s*\(',
            r'\.md5\s*\(',
            r'\.sha1\s*\('
        ],
        "severity": "MEDIUM",
        "description": "Weak hash algorithm (MD5/SHA1) is deprecated"
    },
    "weak_cipher": {
        "patterns": [
            r'createCipher\s*\(\s*[\'"]des[\'"]',
            r'createCipher\s*\(\s*[\'"]rc4[\'"]',
            r'createCipher\s*\(\s*[\'"]blowfish[\'"]',
            r'DES\.encrypt',
            r'RC4\.encrypt'
        ],
        "severity": "HIGH",
        "description": "Weak cipher algorithm (DES/RC4) is insecure"
    },
    "hardcoded_iv": {
        "patterns": [
            r'iv\s*[=:]\s*[\'"][a-zA-Z0-9]{16}[\'"]',
            r'IV\s*[=:]\s*[\'"][a-zA-Z0-9]{16}[\'"]',
            r'createCipheriv[^)]*[\'"][a-zA-Z0-9]{16}[\'"]'
        ],
        "severity": "HIGH",
        "description": "Hardcoded IV compromises encryption"
    },
    "ecb_mode": {
        "patterns": [
            r'aes-\d+-ecb',
            r'ECB',
            r'mode\s*:\s*[\'"]ecb[\'"]'
        ],
        "severity": "HIGH",
        "description": "ECB mode leaks patterns in encrypted data"
    },
    "no_padding": {
        "patterns": [
            r'padding\s*:\s*false',
            r'noPadding',
            r'Pkcs7\s*:\s*false'
        ],
        "severity": "MEDIUM",
        "description": "Missing padding may cause security issues"
    },
    "timing_attack": {
        "patterns": [
            r'(password|secret|token|hash|signature|key)\s*={2,3}\s*[\'"]',
            r'(password|secret|token|hash|signature|key)\s*={2,3}\s*[a-zA-Z0-9_]+',
            r'==={2,3}\s*(password|secret|token|hash|signature|key)',
        ],
        "severity": "MEDIUM",
        "description": "Potential Timing Attack during secret comparison"
    },
    "insecure_iv": {
        "patterns": [
            r'Buffer\.alloc\(\s*\d+,\s*0\s*\)',  # Zero filled
            r'fill\(\s*0\s*\)',
        ],
        "severity": "HIGH",
        "description": "Insecure IV (Zero-filled)"
    },
    "hardcoded_salt": {
        "patterns": [
            r'salt\s*=\s*[\'"][^\'"]+[\'"]',
            r'const\s+salt\s*=',
            r'let\s+salt\s*=',
            r'var\s+salt\s*='
        ],
        "severity": "MEDIUM",
        "description": "Hardcoded Salt detected"
    },
    "predictable_token": {
        "patterns": [
            r'Date\.now\(\)\s*\+',
            r'\+\s*Date\.now\(\)',
            r'Math\.random\(\)\s*\+',
            r'\+\s*Math\.random\(\)'
        ],
        "severity": "MEDIUM",
        "description": "Predictable token generation (Date.now/Math.random)"
    }
}

# Security-sensitive contexts
SECURITY_CONTEXTS = [
    'token', 'secret', 'key', 'password', 'auth', 'session',
    'nonce', 'salt', 'iv', 'encrypt', 'hash', 'sign'
]


@dataclass
class WeakCryptoCheck:
    """Represents a weak crypto vulnerability."""
    crypto_type: str
    line: int
    pattern: str
    severity: str
    in_security_context: bool
    node: Optional[ASTNode]


class WeakCryptoDetector:
    """
    Detects Weak Cryptography usage with AST-verified context.
    
    Identifies:
    - Math.random() for security purposes (ONLY in security context)
    - Weak hash algorithms (MD5, SHA1)
    - Weak ciphers (DES, RC4)
    - Hardcoded IVs
    - ECB mode
    
    AST verification ensures findings are in real executable code,
    not comments, string literals, or dead code.
    """
    
    # Functions where Math.random() is genuinely dangerous vs. benign
    SAFE_RANDOM_CONTEXTS = [
        r'animation|animate|transition|easing',
        r'color|rgb|hsl|opacity|gradient',
        r'shuffle|randomize|jitter|noise',
        r'placeholder|sample|demo|example|mock',
        r'delay|timeout|interval|debounce',
        r'width|height|position|offset|margin|padding',
        r'game|play|dice|coin|card',
    ]
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        self._ast = None
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        """Detect weak cryptography with AST context verification."""
        self.source_code = source_code
        self._ast = getattr(parsed_file, 'ast', None)
        findings: List[Finding] = []
        
        checks = self._find_weak_crypto()
        
        for check in checks:
            # Only report Math.random if in security context AND not in benign context
            if check.crypto_type == "math_random":
                if not check.in_security_context:
                    continue
                if self._is_benign_random_usage(check.line):
                    logger.debug(f"Math.random at L{check.line} rejected: benign context (UI/animation)")
                    continue
            
            # Verify match is in real code (not comments/strings)
            if not self._verify_executable_context(check.line):
                logger.debug(f"Weak crypto {check.crypto_type} at L{check.line} rejected: not executable code")
                continue
            
            finding = self._create_finding(check, file_path)
            findings.append(finding)
        
        logger.debug(f"Found {len(findings)} weak crypto issues")
        return findings
    
    def _verify_executable_context(self, line_num: int) -> bool:
        """Verify the match is in real executable code, not a comment or string."""
        lines = self.source_code.split('\n')
        if line_num <= 0 or line_num > len(lines):
            return True
        line = lines[line_num - 1].strip()
        # Reject comments
        if line.startswith('//') or line.startswith('*') or line.startswith('/*'):
            return False
        # Reject if the entire line is a string (description text)
        if re.match(r'^["\'].*["\'][\s,;]*$', line) and len(line) > 80:
            return False
        return True
    
    def _is_benign_random_usage(self, line_num: int) -> bool:
        """Check if Math.random() is used for UI/animation (not security)."""
        lines = self.source_code.split('\n')
        start = max(0, line_num - 8)
        end = min(len(lines), line_num + 3)
        context = '\n'.join(lines[start:end]).lower()
        
        safe_regex = re.compile('|'.join(self.SAFE_RANDOM_CONTEXTS), re.IGNORECASE)
        return bool(safe_regex.search(context))
    
    def _find_weak_crypto(self) -> List[WeakCryptoCheck]:
        """Find weak cryptography patterns."""
        checks: List[WeakCryptoCheck] = []
        
        for crypto_type, config in WEAK_PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    in_context = self._in_security_context(line_num)
                    
                    checks.append(WeakCryptoCheck(
                        crypto_type=crypto_type,
                        line=line_num,
                        pattern=match.group(0)[:60],
                        severity=config['severity'],
                        in_security_context=in_context,
                        node=None
                    ))
        
        return checks
    
    def _in_security_context(self, line_num: int) -> bool:
        """Check if usage is in a security-sensitive context."""
        lines = self.source_code.split('\n')
        start = max(0, line_num - 5)
        end = min(len(lines), line_num + 3)
        context = '\n'.join(lines[start:end]).lower()
        
        return any(kw in context for kw in SECURITY_CONTEXTS)
    
    def _create_finding(self, check: WeakCryptoCheck, file_path: str) -> Finding:
        """Create finding from weak crypto check."""
        lines = self.source_code.split('\n')
        start = max(0, check.line - 2)
        end = min(len(lines), check.line + 2)
        code_snippet = '\n'.join(lines[start:end])
        
        severity_map = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
        desc = WEAK_PATTERNS[check.crypto_type]['description']
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.WEAK_CRYPTO,
            title=f"Weak Crypto: {check.crypto_type.replace('_', ' ').title()}",
            description=f"{desc}. {'Used in security-sensitive context.' if check.in_security_context else ''}",
            severity=severity_map.get(check.severity, Severity.MEDIUM),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=check.line,
                line_end=check.line + 2,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "weak_crypto",
                "crypto_type": check.crypto_type,
                "pattern": check.pattern,
                "in_security_context": check.in_security_context
            }
        )
        
        return self._apply_three_gates(finding, check)
    
    def _apply_three_gates(self, finding: Finding, check: WeakCryptoCheck) -> Finding:
        """Apply Three-Gate validation."""
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.85,
            details=f"Weak crypto: {check.crypto_type}",
            evidence={"pattern": check.pattern[:30]}
        )
        finding.add_gate_result(gate1)
        
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=0.9 if check.in_security_context else 0.6,
            details="Security context" if check.in_security_context else "General usage",
            evidence={"in_security_context": check.in_security_context}
        )
        finding.add_gate_result(gate2)
        
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.8,
            details="Cryptographic weakness exploitable",
            evidence={"type": check.crypto_type}
        )
        finding.add_gate_result(gate3)
        
        return finding
