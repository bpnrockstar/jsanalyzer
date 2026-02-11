"""
Library Detection & Version Extraction.
Detects JavaScript libraries and extracts version information.
"""

import logging
import re
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
import hashlib

logger = logging.getLogger(__name__)

# Stub database of known hashes (in real world this would be massive or API-based)
KNOWN_HASHES = {
    # jQuery 3.6.0 minified (example hash)
    "jquery@3.6.0": "e9b34cf226759c9b4c0575d50711cc862892a014290740a1b6d4187311181463",
    # Lodash 4.17.21 minified
    "lodash@4.17.21": "b652882c5a2c4172c72210080614144349479e51c27d4da05710271973059632"
}

# Library detection patterns
LIBRARY_PATTERNS = {
    "jquery": {
        "patterns": [
            r'jQuery\s+(?:JavaScript Library\s+)?v?(\d+\.\d+(?:\.\d+)?)',
            r'jquery[.-](\d+\.\d+(?:\.\d+)?)',
            r'jQuery\.fn\.jquery\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "global_check": "jQuery.fn.jquery",
        "min_vulnerable": "3.5.0"
    },
    "lodash": {
        "patterns": [
            r'Lodash\s+(\d+\.\d+(?:\.\d+)?)',
            r'lodash[.-](\d+\.\d+(?:\.\d+)?)',
            r'VERSION\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)["\'].*lodash',
        ],
        "global_check": "_.VERSION",
        "min_vulnerable": "4.17.21"
    },
    "angular": {
        "patterns": [
            r'AngularJS\s+v(\d+\.\d+(?:\.\d+)?)',
            r'angular[.-](\d+\.\d+(?:\.\d+)?)',
            r'angular\.version\s*[=:]\s*\{[^}]*full:\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "global_check": "angular.version.full",
        "min_vulnerable": "1.8.0"
    },
    "react": {
        "patterns": [
            r'React\s+v?(\d+\.\d+(?:\.\d+)?)',
            r'react[.-](\d+\.\d+(?:\.\d+)?)',
            r'React\.version\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "global_check": "React.version",
        "min_vulnerable": "18.0.0"
    },
    "vue": {
        "patterns": [
            r'Vue\.js\s+v(\d+\.\d+(?:\.\d+)?)',
            r'vue[.-](\d+\.\d+(?:\.\d+)?)',
            r'Vue\.version\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "global_check": "Vue.version",
        "min_vulnerable": "3.0.0"
    },
    "moment": {
        "patterns": [
            r'Moment\.js\s+(\d+\.\d+(?:\.\d+)?)',
            r'moment[.-](\d+\.\d+(?:\.\d+)?)',
            r'moment\.version\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "global_check": "moment.version",
        "min_vulnerable": "2.29.4"
    },
    "bootstrap": {
        "patterns": [
            r'Bootstrap\s+v?(\d+\.\d+(?:\.\d+)?)',
            r'bootstrap[.-](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "5.0.0"
    },
    "axios": {
        "patterns": [
            r'axios[.-](\d+\.\d+(?:\.\d+)?)',
            r'axios\.VERSION\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "1.0.0"
    },
    "handlebars": {
        "patterns": [
            r'Handlebars\s+v(\d+\.\d+(?:\.\d+)?)',
            r'handlebars[.-](\d+\.\d+(?:\.\d+)?)',
            r'Handlebars\.VERSION\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "4.7.7"
    },
    "underscore": {
        "patterns": [
            r'Underscore\.js\s+(\d+\.\d+(?:\.\d+)?)',
            r'underscore[.-](\d+\.\d+(?:\.\d+)?)',
            r'_\.VERSION\s*[=:]\s*["\'](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "1.13.0"
    },
    "backbone": {
        "patterns": [
            r'Backbone\.js\s+(\d+\.\d+(?:\.\d+)?)',
            r'backbone[.-](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "1.4.0"
    },
    "ember": {
        "patterns": [
            r'Ember\.js\s+(\d+\.\d+(?:\.\d+)?)',
            r'ember[.-](\d+\.\d+(?:\.\d+)?)',
        ],
        "min_vulnerable": "4.0.0"
    }
}

# Webpack module patterns
WEBPACK_PATTERNS = [
    r'/\*\*\*/\s*["\']\.?/node_modules/([^/]+)',
    r'__webpack_require__\s*\(\s*["\']([^"\']+)["\']',
]


@dataclass
class DetectedLibrary:
    """Represents a detected library."""
    name: str
    version: str
    files: List[str] = field(default_factory=list)
    detection_method: str = "pattern"
    is_vulnerable: bool = False
    min_safe_version: str = ""
    line: int = 0
    is_modified: bool = False # True if hash mismatch (vendor tampering)


class LibraryDetector:
    """
    Detects JavaScript libraries and their versions.
    
    Detection methods:
    1. Header comments
    2. Global object versions
    3. Webpack/build artifacts
    4. Filename patterns
    """
    
    def __init__(self):
        self.detected: Dict[str, DetectedLibrary] = {}
        self.stats = {
            "files_scanned": 0,
            "libraries_found": 0,
            "vulnerable_libraries": 0
        }
    
    def detect(self, code: str, file_path: str = "unknown") -> List[DetectedLibrary]:
        """
        Detect libraries in JavaScript code.
        
        Args:
            code: JavaScript source code
            file_path: Path to the source file
        
        Returns:
            List of detected libraries
        """
        self.stats["files_scanned"] += 1
        libraries: List[DetectedLibrary] = []
        
        # Check each library pattern
        file_hash = None
        
        for lib_name, config in LIBRARY_PATTERNS.items():
            for pattern in config["patterns"]:
                matches = re.finditer(pattern, code, re.IGNORECASE)
                for match in matches:
                    version = match.group(1)
                    line = code[:match.start()].count('\n') + 1
                    
                    # Calculate hash if not already done
                    if not file_hash:
                         file_hash = hashlib.sha256(code.encode()).hexdigest()
                    
                    # Check modification status
                    key = f"{lib_name}@{version}"
                    is_modified = False
                    if key in KNOWN_HASHES:
                        if file_hash != KNOWN_HASHES[key]:
                            is_modified = True
                            logger.warning(f"Modified vendor file detected: {file_path} ({key})")
                    
                    lib = DetectedLibrary(
                        name=lib_name,
                        version=version,
                        files=[file_path],
                        detection_method="header_pattern",
                        line=line,
                        min_safe_version=config.get("min_vulnerable", ""),
                        is_modified=is_modified
                    )
                    
                    # Check if vulnerable
                    lib.is_vulnerable = self._is_vulnerable(
                        version, config.get("min_vulnerable", "")
                    )
                    
                    libraries.append(lib)
                    self._add_to_detected(lib)
                    break  # Only match once per library
        
        # Check webpack modules
        webpack_libs = self._detect_webpack_modules(code, file_path)
        libraries.extend(webpack_libs)
        
        # Check filename for library hints
        filename_lib = self._detect_from_filename(file_path)
        if filename_lib:
            # Hash check for filename detection too
            if not file_hash:
                 file_hash = hashlib.sha256(code.encode()).hexdigest()
                 
            key = f"{filename_lib.name}@{filename_lib.version}"
            if key in KNOWN_HASHES:
                if file_hash != KNOWN_HASHES[key]:
                    filename_lib.is_modified = True
                    logger.warning(f"Modified vendor file detected: {file_path} ({key})")
            
            libraries.append(filename_lib)
        
        self.stats["libraries_found"] = len(self.detected)
        self.stats["vulnerable_libraries"] = sum(
            1 for lib in self.detected.values() if lib.is_vulnerable
        )
        
        return libraries
    
    def _is_vulnerable(self, version: str, min_safe: str) -> bool:
        """Check if version is vulnerable (below min_safe)."""
        if not min_safe:
            return False
        
        try:
            v_parts = [int(x) for x in version.split('.')[:3]]
            s_parts = [int(x) for x in min_safe.split('.')[:3]]
            
            # Pad to same length
            while len(v_parts) < 3:
                v_parts.append(0)
            while len(s_parts) < 3:
                s_parts.append(0)
            
            return tuple(v_parts) < tuple(s_parts)
        except (ValueError, AttributeError):
            return False
    
    def _add_to_detected(self, lib: DetectedLibrary) -> None:
        """Add library to detected index."""
        key = f"{lib.name}@{lib.version}"
        if key in self.detected:
            self.detected[key].files.extend(lib.files)
        else:
            self.detected[key] = lib
    
    def _detect_webpack_modules(self, code: str, file_path: str) -> List[DetectedLibrary]:
        """Detect libraries from webpack bundle."""
        libraries = []
        
        for pattern in WEBPACK_PATTERNS:
            matches = re.finditer(pattern, code)
            for match in matches:
                module_name = match.group(1)
                
                # Extract library name
                if '/' in module_name:
                    module_name = module_name.split('/')[0]
                
                if module_name.startswith('@'):
                    continue  # Skip scoped packages for now
                
                if module_name in LIBRARY_PATTERNS:
                    libraries.append(DetectedLibrary(
                        name=module_name,
                        version="unknown",
                        files=[file_path],
                        detection_method="webpack_module"
                    ))
        
        return libraries
    
    def _detect_from_filename(self, file_path: str) -> Optional[DetectedLibrary]:
        """Detect library from filename."""
        filename = file_path.lower()
        
        for lib_name in LIBRARY_PATTERNS:
            # Match patterns like jquery-3.6.0.min.js
            pattern = rf'{lib_name}[-.](\d+\.\d+(?:\.\d+)?)'
            match = re.search(pattern, filename)
            if match:
                version = match.group(1)
                config = LIBRARY_PATTERNS[lib_name]
                
                lib = DetectedLibrary(
                    name=lib_name,
                    version=version,
                    files=[file_path],
                    detection_method="filename"
                )
                lib.is_vulnerable = self._is_vulnerable(
                    version, config.get("min_vulnerable", "")
                )
                self._add_to_detected(lib)
                return lib
        
        return None
    
    def get_all_detected(self) -> Dict[str, DetectedLibrary]:
        """Get all detected libraries."""
        return self.detected
    
    def get_vulnerable(self) -> List[DetectedLibrary]:
        """Get only vulnerable libraries."""
        return [lib for lib in self.detected.values() if lib.is_vulnerable]
    
    def get_stats(self) -> Dict:
        """Get detection statistics."""
        return self.stats
    
    def export(self) -> Dict:
        """Export all detected libraries."""
        return {
            name: {
                "version": lib.version,
                "files": lib.files,
                "detection_method": lib.detection_method,
                "is_vulnerable": lib.is_vulnerable
            }
            for name, lib in self.detected.items()
        }
