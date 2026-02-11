"""
Configuration management for JSAnalyzer.
"""

import os
from dataclasses import dataclass, field
from typing import Optional, List
from pathlib import Path


@dataclass
class CollectionConfig:
    """Configuration for the collection module."""
    
    # Output directory for downloaded JS files
    output_dir: Path = field(default_factory=lambda: Path("./js_output"))
    
    # Timeout settings (seconds)
    request_timeout: int = 30
    browser_timeout: int = 60
    
    # Rate limiting
    requests_per_second: float = 10.0
    
    # Browser settings for dynamic collection
    headless: bool = True
    browser_type: str = "chromium"  # chromium, firefox, webkit
    
    # User agent
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    
    # Cookies file path (Netscape format)
    cookies_file: Optional[Path] = None
    
    # Wayback/GAU settings
    wayback_enabled: bool = True
    gau_enabled: bool = True
    
    # Katana settings
    katana_depth: int = 3
    katana_concurrent: int = 10
    
    # Dynamic collection settings
    scroll_count: int = 5
    click_interactive: bool = True
    wait_after_action: float = 1.0


@dataclass
class ValidationConfig:
    """Configuration for the validation module."""
    
    # Confidence threshold (0-100)
    confidence_threshold: float = 85.0
    
    # Gate weights
    ast_weight: float = 0.25
    context_weight: float = 0.25
    exploit_weight: float = 0.30
    ai_weight: float = 0.20
    
    # AI validation settings
    ai_enabled: bool = True
    ai_model: str = "gemini-pro"
    ai_api_key: Optional[str] = None
    
    # Context exclusions
    exclude_test_files: bool = True
    exclude_comments: bool = True
    exclude_dead_code: bool = True


@dataclass
class ReportingConfig:
    """Configuration for the reporting module."""
    
    # Output formats
    output_formats: List[str] = field(default_factory=lambda: ["json", "html", "markdown"])
    
    # Report directory
    report_dir: Path = field(default_factory=lambda: Path("./reports"))
    
    # Include PoC in report
    include_poc: bool = True
    
    # Verbosity level
    verbose: bool = False


@dataclass
class NotificationConfig:
    """Configuration for webhook notifications."""

    enabled: bool = False
    webhook_url: Optional[str] = None
    platform: str = "slack"  # slack, discord, teams
    min_severity: str = "high"  # Only notify on high/critical


@dataclass
class Config:
    """
    Main configuration class for JSAnalyzer.

    Combines all module configurations into a single unified configuration.
    """

    collection: CollectionConfig = field(default_factory=CollectionConfig)
    validation: ValidationConfig = field(default_factory=ValidationConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)

    # Global settings
    debug: bool = False
    log_level: str = "INFO"
    max_workers: int = 10
    enable_deduplication: bool = True
    hide_duplicates: bool = False

    # Phase 5: Performance & Scalability
    enable_incremental: bool = True
    redis_url: Optional[str] = None  # Redis URL for distributed scanning
    distributed_workers: int = 4

    # Phase 6: Polish & UX
    enable_pdf_export: bool = False
    enable_dashboard: bool = True
    
    @classmethod
    def from_env(cls) -> "Config":
        """Create configuration from environment variables."""
        config = cls()
        
        # Override with environment variables
        if os.getenv("JSANALYZER_DEBUG"):
            config.debug = os.getenv("JSANALYZER_DEBUG", "").lower() == "true"
        
        if os.getenv("JSANALYZER_CONFIDENCE_THRESHOLD"):
            config.validation.confidence_threshold = float(
                os.getenv("JSANALYZER_CONFIDENCE_THRESHOLD", "85.0")
            )
        
        if os.getenv("JSANALYZER_AI_API_KEY"):
            config.validation.ai_api_key = os.getenv("JSANALYZER_AI_API_KEY")
        
        if os.getenv("JSANALYZER_OUTPUT_DIR"):
            config.collection.output_dir = Path(os.getenv("JSANALYZER_OUTPUT_DIR"))
        
        return config
    
    def validate(self) -> bool:
        """Validate configuration values."""
        errors = []
        
        # Validate confidence threshold
        if not 0 <= self.validation.confidence_threshold <= 100:
            errors.append("Confidence threshold must be between 0 and 100")
        
        # Validate weights sum to 1.0
        weight_sum = (
            self.validation.ast_weight +
            self.validation.context_weight +
            self.validation.exploit_weight +
            self.validation.ai_weight
        )
        if abs(weight_sum - 1.0) > 0.001:
            errors.append(f"Validation weights must sum to 1.0, got {weight_sum}")
        
        if errors:
            raise ValueError(f"Configuration errors: {'; '.join(errors)}")
        
        return True
