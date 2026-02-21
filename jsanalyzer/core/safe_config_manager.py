"""
Secure configuration management with schema validation.
Prevents arbitrary code execution via YAML/JSON deserialization.
"""

import yaml
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from dataclasses import dataclass, field
import logging
from enum import Enum

logger = logging.getLogger(__name__)


class ConfigSecurityError(Exception):
    """Raised when config loading/validation fails."""
    pass


class SeverityLevel(str, Enum):
    """Finding severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class TaintSource:
    """Taint source configuration."""
    pattern: str
    type: str
    severity: SeverityLevel = SeverityLevel.MEDIUM
    description: str = ""
    frameworks: List[str] = field(default_factory=list)


@dataclass
class TaintSink:
    """Taint sink configuration."""
    pattern: str
    type: str
    dangerous_args: List[int] = field(default_factory=list)
    severity: SeverityLevel = SeverityLevel.HIGH
    description: str = ""
    frameworks: List[str] = field(default_factory=list)


@dataclass
class DetectionRule:
    """Detection rule configuration."""
    id: str
    name: str
    description: str
    severity: SeverityLevel
    patterns: List[str]
    category: str
    cwe: Optional[List[str]] = None
    owasp: Optional[List[str]] = None
    references: List[str] = field(default_factory=list)
    enabled: bool = True


@dataclass
class AnalysisConfig:
    """Main analysis configuration."""
    enabled_detectors: List[str] = field(default_factory=list)
    disabled_detectors: List[str] = field(default_factory=list)
    confidence_threshold: float = 0.7
    max_file_size: int = 50 * 1024 * 1024
    taint_sources: List[TaintSource] = field(default_factory=list)
    taint_sinks: List[TaintSink] = field(default_factory=list)
    custom_rules: List[DetectionRule] = field(default_factory=list)
    framework_detection: bool = True
    ai_validation: bool = False
    active_testing: bool = False


class SafeConfigManager:
    """
    Secure configuration manager with:
    - Safe YAML/JSON loading (no code execution)
    - Schema validation
    - Type enforcement
    - Default value handling
    - Configuration merging
    """
    
    def __init__(self, config_path: Optional[Path] = None):
        """
        Initialize config manager.
        
        Args:
            config_path: Path to config file (YAML or JSON)
        """
        self.config_path = config_path
        self.config: AnalysisConfig = AnalysisConfig()
        
        if config_path:
            self.load_config(config_path)
    
    def load_yaml_safe(self, path: Path) -> Dict[str, Any]:
        """
        Load YAML file safely (no code execution).
        
        Args:
            path: Path to YAML file
            
        Returns:
            Parsed configuration dict
            
        Raises:
            ConfigSecurityError: On parse errors or security violations
        """
        if not path.exists():
            raise ConfigSecurityError(f"Config file not found: {path}")
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                # CRITICAL: Use safe_load to prevent code execution
                # yaml.load() without Loader is DANGEROUS
                data = yaml.safe_load(f)
            
            if not isinstance(data, dict):
                raise ConfigSecurityError(
                    f"Config must be a dictionary, got {type(data)}"
                )
            
            logger.info(f"Loaded config from {path}")
            return data
            
        except yaml.YAMLError as e:
            raise ConfigSecurityError(f"YAML parse error: {e}")
        except Exception as e:
            raise ConfigSecurityError(f"Failed to load config: {e}")
    
    def load_json_safe(self, path: Path) -> Dict[str, Any]:
        """Load JSON file safely."""
        if not path.exists():
            raise ConfigSecurityError(f"Config file not found: {path}")
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            if not isinstance(data, dict):
                raise ConfigSecurityError(
                    f"Config must be a dictionary, got {type(data)}"
                )
            
            logger.info(f"Loaded config from {path}")
            return data
            
        except json.JSONDecodeError as e:
            raise ConfigSecurityError(f"JSON parse error: {e}")
        except Exception as e:
            raise ConfigSecurityError(f"Failed to load config: {e}")
    
    def validate_severity(self, value: str) -> SeverityLevel:
        """Validate severity level."""
        try:
            return SeverityLevel(value.upper())
        except ValueError:
            logger.warning(f"Invalid severity '{value}', defaulting to MEDIUM")
            return SeverityLevel.MEDIUM
    
    def parse_taint_sources(self, data: List[Dict[str, Any]]) -> List[TaintSource]:
        """Parse and validate taint sources."""
        sources = []
        
        for item in data:
            if not isinstance(item, dict):
                logger.warning(f"Skipping invalid taint source: {item}")
                continue
            
            try:
                source = TaintSource(
                    pattern=str(item.get('pattern', '')),
                    type=str(item.get('type', 'unknown')),
                    severity=self.validate_severity(item.get('severity', 'MEDIUM')),
                    description=str(item.get('description', '')),
                    frameworks=item.get('frameworks', [])
                )
                sources.append(source)
            except Exception as e:
                logger.warning(f"Failed to parse taint source: {e}")
        
        return sources
    
    def parse_taint_sinks(self, data: List[Dict[str, Any]]) -> List[TaintSink]:
        """Parse and validate taint sinks."""
        sinks = []
        
        for item in data:
            if not isinstance(item, dict):
                logger.warning(f"Skipping invalid taint sink: {item}")
                continue
            
            try:
                sink = TaintSink(
                    pattern=str(item.get('pattern', '')),
                    type=str(item.get('type', 'unknown')),
                    dangerous_args=item.get('dangerous_args', []),
                    severity=self.validate_severity(item.get('severity', 'HIGH')),
                    description=str(item.get('description', '')),
                    frameworks=item.get('frameworks', [])
                )
                sinks.append(sink)
            except Exception as e:
                logger.warning(f"Failed to parse taint sink: {e}")
        
        return sinks
    
    def parse_custom_rules(self, data: List[Dict[str, Any]]) -> List[DetectionRule]:
        """Parse and validate custom detection rules."""
        rules = []
        
        for item in data:
            if not isinstance(item, dict):
                logger.warning(f"Skipping invalid rule: {item}")
                continue
            
            try:
                rule = DetectionRule(
                    id=str(item.get('id', f"custom_{len(rules)}")),
                    name=str(item.get('name', 'Unnamed Rule')),
                    description=str(item.get('description', '')),
                    severity=self.validate_severity(item.get('severity', 'MEDIUM')),
                    patterns=item.get('patterns', []),
                    category=str(item.get('category', 'custom')),
                    cwe=item.get('cwe'),
                    owasp=item.get('owasp'),
                    references=item.get('references', []),
                    enabled=bool(item.get('enabled', True))
                )
                rules.append(rule)
            except Exception as e:
                logger.warning(f"Failed to parse rule: {e}")
        
        return rules
    
    def load_config(self, path: Path) -> AnalysisConfig:
        """
        Load and validate configuration file.
        
        Args:
            path: Path to config file (.yaml, .yml, or .json)
            
        Returns:
            Validated AnalysisConfig
            
        Raises:
            ConfigSecurityError: On validation failures
        """
        # Determine format from extension
        suffix = path.suffix.lower()
        
        if suffix in ['.yaml', '.yml']:
            raw_config = self.load_yaml_safe(path)
        elif suffix == '.json':
            raw_config = self.load_json_safe(path)
        else:
            raise ConfigSecurityError(f"Unsupported config format: {suffix}")
        
        # Parse into structured config
        try:
            config = AnalysisConfig(
                enabled_detectors=raw_config.get('enabled_detectors', []),
                disabled_detectors=raw_config.get('disabled_detectors', []),
                confidence_threshold=float(raw_config.get('confidence_threshold', 0.7)),
                max_file_size=int(raw_config.get('max_file_size', 50 * 1024 * 1024)),
                framework_detection=bool(raw_config.get('framework_detection', True)),
                ai_validation=bool(raw_config.get('ai_validation', False)),
                active_testing=bool(raw_config.get('active_testing', False))
            )
            
            # Parse taint configuration
            if 'taint_sources' in raw_config:
                config.taint_sources = self.parse_taint_sources(
                    raw_config['taint_sources']
                )
            
            if 'taint_sinks' in raw_config:
                config.taint_sinks = self.parse_taint_sinks(
                    raw_config['taint_sinks']
                )
            
            # Parse custom rules
            if 'custom_rules' in raw_config:
                config.custom_rules = self.parse_custom_rules(
                    raw_config['custom_rules']
                )
            
            self.config = config
            logger.info(f"Loaded {len(config.taint_sources)} sources, "
                       f"{len(config.taint_sinks)} sinks, "
                       f"{len(config.custom_rules)} custom rules")
            
            return config
            
        except Exception as e:
            raise ConfigSecurityError(f"Config validation failed: {e}")
    
    def get_enabled_detectors(self) -> List[str]:
        """Get list of enabled detectors after filtering."""
        if self.config.enabled_detectors:
            # Explicit allowlist
            enabled = set(self.config.enabled_detectors)
        else:
            # All detectors enabled by default
            enabled = set([
                'dom_xss', 'eval_injection', 'csrf', 'cors', 
                'prototype_pollution', 'open_redirect', 'ssrf',
                'jwt', 'websocket', 'business_logic', 'dependency_audit'
            ])
        
        # Remove disabled
        enabled -= set(self.config.disabled_detectors)
        
        return list(enabled)
