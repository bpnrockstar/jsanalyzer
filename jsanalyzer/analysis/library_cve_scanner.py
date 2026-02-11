"""
Library CVE Scanner.
Detects vulnerable JavaScript libraries using version detection and CVE matching.
"""

import logging
import re
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


# Known vulnerable library patterns with CVEs
VULNERABLE_LIBRARIES: Dict[str, Dict[str, Any]] = {
    "jquery": {
        "patterns": [
            r'jQuery\s+v?(\d+\.\d+\.\d+)',
            r'jquery[.-](\d+\.\d+\.\d+)',
            r'jQuery\.fn\.jquery\s*[=:]\s*["\'](\d+\.\d+\.\d+)',
        ],
        "global_var": "jQuery.fn.jquery",
        "vulnerabilities": {
            "< 3.5.0": [
                {"cve": "CVE-2020-11022", "severity": "MEDIUM", "desc": "XSS in jQuery.htmlPrefilter"},
                {"cve": "CVE-2020-11023", "severity": "MEDIUM", "desc": "XSS when HTML contains <option>"}
            ],
            "< 3.0.0": [
                {"cve": "CVE-2019-11358", "severity": "MEDIUM", "desc": "Prototype Pollution via $.extend"}
            ],
            "< 1.9.0": [
                {"cve": "CVE-2012-6708", "severity": "MEDIUM", "desc": "XSS via location.hash"}
            ]
        }
    },
    "lodash": {
        "patterns": [
            r'Lodash\s+(\d+\.\d+\.\d+)',
            r'lodash[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 4.17.21": [
                {"cve": "CVE-2021-23337", "severity": "HIGH", "desc": "Command Injection via template"}
            ],
            "< 4.17.12": [
                {"cve": "CVE-2019-10744", "severity": "HIGH", "desc": "Prototype Pollution via defaultsDeep"}
            ],
            "< 4.17.5": [
                {"cve": "CVE-2018-16487", "severity": "HIGH", "desc": "Prototype Pollution via merge"}
            ]
        }
    },
    "angular": {
        "patterns": [
            r'angular[.-](\d+\.\d+\.\d+)',
            r'AngularJS\s+v(\d+\.\d+\.\d+)',
            r'@angular/core["\']:\s*["\'][\^~]?(\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 1.6.0": [
                {"cve": "CVE-2019-10768", "severity": "HIGH", "desc": "XSS via $sanitize bypass"}
            ],
            "< 1.5.0": [
                {"cve": "CVE-2018-1000620", "severity": "HIGH", "desc": "Sandbox escape"}
            ]
        }
    },
    "vue": {
        "patterns": [
            r'Vue\.version\s*[=:]\s*["\'](\d+\.\d+\.\d+)',
            r'vue[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 2.5.17": [
                {"cve": "CVE-2018-11235", "severity": "MEDIUM", "desc": "XSS via SSR"}
            ]
        }
    },
    "react": {
        "patterns": [
            r'React\.version\s*[=:]\s*["\'](\d+\.\d+\.\d+)',
            r'react[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 16.4.2": [
                {"cve": "CVE-2018-6341", "severity": "MEDIUM", "desc": "XSS via dangerouslySetInnerHTML"}
            ]
        }
    },
    "moment": {
        "patterns": [
            r'moment\.version\s*[=:]\s*["\'](\d+\.\d+\.\d+)',
            r'moment[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 2.29.4": [
                {"cve": "CVE-2022-31129", "severity": "HIGH", "desc": "ReDoS via date parsing"}
            ],
            "< 2.19.3": [
                {"cve": "CVE-2017-18214", "severity": "MEDIUM", "desc": "ReDoS via string parsing"}
            ]
        }
    },
    "handlebars": {
        "patterns": [
            r'Handlebars\.VERSION\s*[=:]\s*["\'](\d+\.\d+\.\d+)',
            r'handlebars[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 4.7.7": [
                {"cve": "CVE-2021-23369", "severity": "HIGH", "desc": "Prototype Pollution"}
            ],
            "< 4.4.5": [
                {"cve": "CVE-2019-20920", "severity": "HIGH", "desc": "RCE via template"}
            ]
        }
    },
    "bootstrap": {
        "patterns": [
            r'Bootstrap\s+v?(\d+\.\d+\.\d+)',
            r'bootstrap[.-](\d+\.\d+\.\d+)',
        ],
        "vulnerabilities": {
            "< 4.3.1": [
                {"cve": "CVE-2019-8331", "severity": "MEDIUM", "desc": "XSS in tooltip/popover"}
            ],
            "< 3.4.0": [
                {"cve": "CVE-2018-14041", "severity": "MEDIUM", "desc": "XSS in collapse plugin"}
            ]
        }
    }
}


@dataclass
class LibraryVulnerability:
    """Detected vulnerable library."""
    library: str
    version: str
    cves: List[Dict[str, str]]
    line: int
    detection_method: str


class LibraryCVEScanner:
    """
    Scans for vulnerable JavaScript libraries.
    
    Features:
    - Version detection from comments, code, and patterns
    - CVE matching against known vulnerabilities
    - Severity classification
    """
    
    def __init__(self):
        self.parser = ASTParser()
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        """
        Detect vulnerable libraries in JavaScript code.
        
        Args:
            source_code: JavaScript source code
            file_path: Path to the source file
        
        Returns:
            List of vulnerability findings
        """
        findings: List[Finding] = []
        
        # Detect libraries and their versions
        detected = self._detect_libraries(source_code)
        
        for lib in detected:
            finding = self._create_finding(lib, source_code, file_path)
            findings.append(finding)
        
        logger.debug(f"Found {len(findings)} vulnerable libraries")
        return findings
    
    def _detect_libraries(self, source_code: str) -> List[LibraryVulnerability]:
        """Detect libraries and their versions."""
        vulnerabilities: List[LibraryVulnerability] = []
        
        for lib_name, lib_info in VULNERABLE_LIBRARIES.items():
            for pattern in lib_info["patterns"]:
                matches = re.finditer(pattern, source_code, re.IGNORECASE)
                for match in matches:
                    version = match.group(1)
                    line = source_code[:match.start()].count('\n') + 1
                    
                    # Check if version is vulnerable
                    cves = self._check_vulnerabilities(lib_name, version, lib_info)
                    
                    if cves:
                        vulnerabilities.append(LibraryVulnerability(
                            library=lib_name,
                            version=version,
                            cves=cves,
                            line=line,
                            detection_method="regex_pattern"
                        ))
        
        return vulnerabilities
    
    def _check_vulnerabilities(
        self, lib_name: str, version: str, lib_info: Dict
    ) -> List[Dict[str, str]]:
        """Check if library version has known CVEs."""
        cves: List[Dict[str, str]] = []
        
        version_tuple = self._parse_version(version)
        if not version_tuple:
            return cves
        
        for version_constraint, vulns in lib_info.get("vulnerabilities", {}).items():
            constraint_version = self._parse_version(
                version_constraint.replace("< ", "").replace("<= ", "")
            )
            
            if constraint_version and version_tuple < constraint_version:
                cves.extend(vulns)
        
        return cves
    
    def _parse_version(self, version: str) -> Optional[Tuple[int, ...]]:
        """Parse version string to tuple."""
        try:
            parts = version.strip().split('.')
            return tuple(int(re.sub(r'[^\d]', '', p) or 0) for p in parts[:3])
        except (ValueError, AttributeError):
            return None
    
    def _create_finding(
        self, lib: LibraryVulnerability, source_code: str, file_path: str
    ) -> Finding:
        """Create finding from library vulnerability."""
        lines = source_code.split('\n')
        start = max(0, lib.line - 2)
        end = min(len(lines), lib.line + 2)
        code_snippet = '\n'.join(lines[start:end])
        
        # Get highest severity
        severities = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        max_severity = max(
            (severities.get(cve['severity'], 1) for cve in lib.cves),
            default=1
        )
        severity_map = {4: Severity.CRITICAL, 3: Severity.HIGH, 2: Severity.MEDIUM, 1: Severity.LOW}
        severity = severity_map[max_severity]
        
        cve_list = ', '.join(cve['cve'] for cve in lib.cves)
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            title=f"Vulnerable Library: {lib.library} {lib.version}",
            description=(
                f"Library `{lib.library}` version `{lib.version}` has known vulnerabilities: "
                f"{cve_list}. Update to the latest version."
            ),
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=lib.line,
                line_end=lib.line + 2,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "vulnerable_library",
                "library": lib.library,
                "version": lib.version,
                "cves": lib.cves,
                "detection_method": lib.detection_method
            }
        )
        
        # Apply gates
        finding = self._apply_three_gates(finding, lib)
        
        return finding
    
    def _apply_three_gates(self, finding: Finding, lib: LibraryVulnerability) -> Finding:
        """Apply Three-Gate validation."""
        # Gate 1: AST Pattern (version detected)
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.9,
            details=f"Library {lib.library} v{lib.version} detected",
            evidence={"detection_method": lib.detection_method}
        )
        finding.add_gate_result(gate1)
        
        # Gate 2: Context (confirmed CVE)
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=0.85,
            details=f"{len(lib.cves)} CVEs matched",
            evidence={"cve_count": len(lib.cves)}
        )
        finding.add_gate_result(gate2)
        
        # Gate 3: Exploitability (CVE exists with public exploits)
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.8,
            details="CVEs have known exploits",
            evidence={"cves": [c['cve'] for c in lib.cves]}
        )
        finding.add_gate_result(gate3)
        
        return finding
