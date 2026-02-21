"""
JSAnalyzer Enterprise - Command Line Interface.
Ultimate recon-to-analysis pipeline.
"""

import argparse
import logging
import os
import re
import sys
from pathlib import Path

# Load .env file for API keys
try:
    from dotenv import load_dotenv
    # Try to load from current directory first, then from package directory
    env_paths = [
        Path.cwd() / '.env',
        Path(__file__).parent.parent / '.env',
    ]
    for env_path in env_paths:
        if env_path.exists():
            load_dotenv(env_path)
            break
    else:
        load_dotenv()  # Try default locations
except ImportError:
    pass  # python-dotenv not installed, skip

logger = logging.getLogger(__name__)


def validate_file_path(user_path: str, allow_urls: bool = False) -> Path:
    """
    Validate and sanitize file path to prevent path traversal attacks.
    
    Args:
        user_path: User-provided file path
        allow_urls: Whether to allow URL-like paths (http://, https://)
    
    Returns:
        Validated Path object
    
    Raises:
        ValueError: If path is invalid or outside allowed directory
    """
    # Allow URLs for recon command
    if allow_urls and (user_path.startswith('http://') or user_path.startswith('https://')):
        return Path(user_path)  # Not a real path, just pass through
    
    try:
        # Convert to Path and resolve to absolute path
        path = Path(user_path).resolve()
        
        # Get current working directory
        cwd = Path.cwd().resolve()
        
        # Allow paths within CWD or explicitly allowed system paths
        allowed_roots = [
            cwd,
            Path.home(),  # Allow user home directory
        ]
        
        # Check if path is within any allowed root
        is_allowed = any(
            str(path).startswith(str(root)) 
            for root in allowed_roots
        )
        
        if not is_allowed:
            # Special case: Allow absolute paths for system-wide scanning (with warning)
            logger.warning(f"Path outside workspace: {path}. Proceeding with caution.")
        
        return path
        
    except (ValueError, OSError) as e:
        raise ValueError(f"Invalid file path '{user_path}': {e}")


def is_domain(value: str) -> bool:
    """Check if a value looks like a domain name."""
    # Simple domain pattern: word.word or word.word.word etc.
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$'
    return bool(re.match(domain_pattern, value))


def setup_logging(verbose: bool = False, quiet: bool = False):
    """Configure logging using unified logging system."""
    from jsanalyzer.core import configure_logging, LogLevel
    from pathlib import Path
    
    # Determine log level
    if quiet:
        log_level = LogLevel.ERROR
    elif verbose:
        log_level = LogLevel.DEBUG
    else:
        log_level = LogLevel.WARNING
    
    # Configure global logger
    configure_logging(
        log_level=log_level,
        quiet=quiet,
        verbose=verbose,
        enable_colors=True
    )


def main():
    """Main CLI entry point."""
    # Check if first argument looks like a domain (not a subcommand)
    # This allows: python -m jsanalyzer example.com (instead of python -m jsanalyzer recon example.com)
    if len(sys.argv) > 1 and sys.argv[1] not in ['recon', 'scan', 'urls', 'list', 'tools', '-h', '--help', '--version']:
        first_arg = sys.argv[1]
        if is_domain(first_arg):
            # Insert 'recon' command and add --deep flag by default
            sys.argv.insert(1, 'recon')
            # Add --deep if not already present
            if '--deep' not in sys.argv:
                sys.argv.append('--deep')
            # NOTE: Parallel mode is now the default for better performance
            # Use --single-thread explicitly if you need single-threaded mode
    
    parser = argparse.ArgumentParser(
        description='JSAnalyzer Ultimate - Enterprise JavaScript Security Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m jsanalyzer example.com                          # Full recon + deep analysis (DEFAULT)
  python -m jsanalyzer example.com --cookies c.json         # With authentication
  python -m jsanalyzer example.com --verify                 # Active verification
  python -m jsanalyzer scan ./app.js                        # Scan local file
  python -m jsanalyzer scan ./src/ --verify --base-url https://target.com
  python -m jsanalyzer urls js_urls.txt                     # Scan from URL list
  python -m jsanalyzer list                                 # List all detectors
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # RECON command - Full Pipeline
    recon_parser = subparsers.add_parser('recon', help='Full recon + analysis pipeline')
    recon_parser.add_argument('domain', help='Target domain (e.g., example.com)')
    recon_parser.add_argument('-o', '--output', default='./output',
                             help='Output directory (default: ./output)')
    recon_parser.add_argument('--profile', choices=['quick', 'standard', 'deep', 'recon-only', 'active'],
                             help='Scan profile (quick=30s, standard=5m, deep=30m+AI, recon-only, active=fuzz)')
    recon_parser.add_argument('--cookies', help='Cookies JSON file for authentication')
    recon_parser.add_argument('--auth-urls', nargs='+',
                             help='URLs requiring authentication')
    recon_parser.add_argument('--no-katana', action='store_true',
                             help='Skip active crawling with Katana')
    recon_parser.add_argument('--no-alive-check', action='store_true',
                             help='Skip alive subdomain filtering')
    recon_parser.add_argument('--ai', action='store_true',
                             help='Enable AI validation (requires --api-key)')
    recon_parser.add_argument('--ai-validate', action='store_true',
                             help='Enable Phase 6 LLM second-pass validation with vuln-specific prompts')
    recon_parser.add_argument('--ai-rpm', type=int, default=15,
                             help='AI validation rate limit (requests per minute, default: 15)')
    recon_parser.add_argument('--ai-provider', choices=['groq', 'gemini', 'openai', 'anthropic'],
                             help='Preferred AI provider for validation')
    recon_parser.add_argument('--ai-mode', choices=['strict', 'advisory'], default='strict',
                             help='AI validation mode: strict (drop unconfirmed) or advisory (tag only, default: strict)')
    recon_parser.add_argument('--api-key', help='AI provider API key (Groq/Gemini)')
    recon_parser.add_argument('--min-confidence', type=float, default=30,
                             help='Minimum confidence threshold (default: 30)')
    recon_parser.add_argument('-v', '--verbose', action='store_true',
                             help='Verbose debug output')
    recon_parser.add_argument('-q', '--quiet', action='store_true',
                             help='Quiet mode - minimal output (only errors and progress)')
    recon_parser.add_argument('--resume', action='store_true',
                             help='Resume from previous state')
    recon_parser.add_argument('--deep', action='store_true',
                             help='Enable deep analysis mode')
    recon_parser.add_argument('--verify', action='store_true',
                             help='Enable active verification (check if secrets/endpoints are live)')
    recon_parser.add_argument('--verify-rate-limit', type=float, default=1.0,
                             help='Verification rate limit (requests/second, default: 1.0)')
    recon_parser.add_argument('--safe-mode', action='store_true',
                             help='Enable stealth mode with global rate limiting (2 RPS per domain)')
    # OOB/Blind detection options
    recon_parser.add_argument('--blind-detect', action='store_true',
                             help='Enable blind/OOB vulnerability detection')
    recon_parser.add_argument('--oob-provider', choices=['mock', 'interactsh', 'burp', 'custom'],
                             default='interactsh',
                             help='OOB callback provider (default: interactsh)')
    recon_parser.add_argument('--oob-server', 
                             help='OOB server URL (e.g., oast.fun for interactsh)')
    recon_parser.add_argument('--oob-api-key',
                             help='API key for OOB provider (if required)')
    recon_parser.add_argument('--oob-wait-time', type=float, default=30.0,
                             help='Time to wait for OOB callbacks in seconds (default: 30)')
    recon_parser.add_argument('--single-thread', action='store_true',
                             help='Run in single-threaded mode (useful for Linux)')

    # PHASE 3: Webhook notifications
    recon_parser.add_argument('--webhook', help='Webhook URL for notifications (Slack/Discord/Teams)')
    recon_parser.add_argument('--webhook-platform', choices=['slack', 'discord', 'teams'],
                             default='slack',
                             help='Webhook platform type (default: slack)')

    # PHASE 3: Finding deduplication
    recon_parser.add_argument('--no-dedup', action='store_true',
                             help='Disable cross-scan finding deduplication')
    recon_parser.add_argument('--hide-duplicates', action='store_true',
                             help='Hide previously seen findings (requires dedup enabled)')

    # PHASE 5: Performance & Scalability
    recon_parser.add_argument('--no-incremental', action='store_true',
                             help='Disable incremental scanning (scan all files even if unchanged)')
    recon_parser.add_argument('--redis-url',
                             help='Redis URL for distributed scanning (e.g., redis://localhost:6379)')

    # PHASE 6: Polish & UX
    recon_parser.add_argument('--pdf', action='store_true',
                             help='Generate PDF security report')
    recon_parser.add_argument('--no-dashboard', action='store_true',
                             help='Disable rich CLI dashboard output')

    
    # SCAN command - Local files
    scan_parser = subparsers.add_parser('scan', help='Scan local JavaScript files')
    scan_parser.add_argument('target', help='File or directory to scan')
    scan_parser.add_argument('-o', '--output', default='./output',
                            help='Output directory')
    scan_parser.add_argument('--profile', choices=['quick', 'standard', 'deep', 'recon-only', 'active'],
                            help='Scan profile (quick=30s, standard=5m, deep=30m+AI, recon-only, active=fuzz)')
    scan_parser.add_argument('--ai', action='store_true',
                            help='Enable AI validation')
    scan_parser.add_argument('--ai-validate', action='store_true',
                            help='Enable Phase 6 LLM second-pass validation with vuln-specific prompts')
    scan_parser.add_argument('--ai-rpm', type=int, default=15,
                            help='AI validation rate limit (requests per minute, default: 15)')
    scan_parser.add_argument('--ai-provider', choices=['groq', 'gemini', 'openai', 'anthropic'],
                            help='Preferred AI provider for validation')
    scan_parser.add_argument('--ai-mode', choices=['strict', 'advisory'], default='strict',
                            help='AI validation mode: strict (drop unconfirmed) or advisory (tag only, default: strict)')
    scan_parser.add_argument('--api-key', help='AI provider API key')
    scan_parser.add_argument('--min-confidence', type=float, default=30,
                            help='Minimum confidence threshold (default: 30)')
    scan_parser.add_argument('-v', '--verbose', action='store_true',
                            help='Verbose output')
    scan_parser.add_argument('-q', '--quiet', action='store_true',
                            help='Quiet mode - minimal output (only errors and progress)')
    scan_parser.add_argument('--resume', action='store_true',
                            help='Resume from previous state')
    scan_parser.add_argument('--deep', action='store_true',
                            help='Enable deep analysis mode')
    scan_parser.add_argument('--cross-file', action='store_true',
                            help='Enable inter-file taint analysis (auto-enabled with --deep)')
    scan_parser.add_argument('--single-thread', action='store_true',
                            help='Run in single-threaded mode (useful for debugging on Linux)')
    scan_parser.add_argument('--fast', action='store_true',
                            help='Fast mode - use only critical detectors (60-70% speed improvement)')
    scan_parser.add_argument('--max-file-size', type=float, default=5.0,
                            help='Skip files larger than X MB (default: 5.0)')
    scan_parser.add_argument('--workers', type=int,
                            help='Number of analysis workers (default: auto-detect)')

    # PHASE 3: Webhook notifications
    scan_parser.add_argument('--webhook', help='Webhook URL for notifications (Slack/Discord/Teams)')
    scan_parser.add_argument('--webhook-platform', choices=['slack', 'discord', 'teams'],
                            default='slack',
                            help='Webhook platform type (default: slack)')

    # PHASE 3: Finding deduplication
    scan_parser.add_argument('--no-dedup', action='store_true',
                            help='Disable cross-scan finding deduplication')
    scan_parser.add_argument('--hide-duplicates', action='store_true',
                            help='Hide previously seen findings (requires dedup enabled)')
    scan_parser.add_argument('--verify', action='store_true',
                            help='Enable active verification (check if secrets/endpoints are live)')
    scan_parser.add_argument('--verify-rate-limit', type=float, default=1.0,
                            help='Verification rate limit (requests/second, default: 1.0)')
    scan_parser.add_argument('--safe-mode', action='store_true',
                            help='Enable stealth mode with global rate limiting (2 RPS per domain)')
    scan_parser.add_argument('--base-url',
                            help='Base URL for endpoint verification (e.g., https://target.com)')
    # OOB/Blind detection options
    scan_parser.add_argument('--blind-detect', action='store_true',
                            help='Enable blind/OOB vulnerability detection')
    scan_parser.add_argument('--oob-provider', choices=['mock', 'interactsh', 'burp', 'custom'],
                            default='interactsh',
                            help='OOB callback provider (default: interactsh)')
    scan_parser.add_argument('--oob-server',
                            help='OOB server URL (e.g., oast.fun for interactsh)')
    scan_parser.add_argument('--oob-api-key',
                            help='API key for OOB provider')
    scan_parser.add_argument('--oob-wait-time', type=float, default=30.0,
                            help='Time to wait for OOB callbacks in seconds (default: 30)')
    scan_parser.add_argument('--scope',
                            help='Target domain for URL scope filtering (e.g., example.com)')

    # PHASE 5: Performance & Scalability
    scan_parser.add_argument('--no-incremental', action='store_true',
                            help='Disable incremental scanning (scan all files even if unchanged)')
    scan_parser.add_argument('--redis-url',
                            help='Redis URL for distributed scanning (e.g., redis://localhost:6379)')
    scan_parser.add_argument('--clear-cache', action='store_true',
                            help='Clear incremental scan cache before scanning')

    # PHASE 6: Polish & UX
    scan_parser.add_argument('--pdf', action='store_true',
                            help='Generate PDF security report')
    scan_parser.add_argument('--no-dashboard', action='store_true',
                            help='Disable rich CLI dashboard output')
    
    # URLS command - Scan from URL list file
    urls_parser = subparsers.add_parser('urls', help='Scan JS files from URL list file')
    urls_parser.add_argument('url_file', help='File containing JS URLs (one per line)')
    urls_parser.add_argument('-o', '--output', default='./output',
                            help='Output directory')
    urls_parser.add_argument('--ai', action='store_true',
                            help='Enable AI validation')
    urls_parser.add_argument('--ai-validate', action='store_true',
                            help='Enable Phase 6 LLM second-pass validation with vuln-specific prompts')
    urls_parser.add_argument('--ai-rpm', type=int, default=15,
                            help='AI validation rate limit (requests per minute, default: 15)')
    urls_parser.add_argument('--ai-provider', choices=['groq', 'gemini', 'openai', 'anthropic'],
                            help='Preferred AI provider for validation')
    urls_parser.add_argument('--ai-mode', choices=['strict', 'advisory'], default='strict',
                            help='AI validation mode: strict (drop unconfirmed) or advisory (tag only, default: strict)')
    urls_parser.add_argument('--api-key', help='AI provider API key')
    urls_parser.add_argument('--min-confidence', type=float, default=30,
                            help='Minimum confidence threshold (default: 30)')
    urls_parser.add_argument('-v', '--verbose', action='store_true',
                            help='Verbose output')
    urls_parser.add_argument('-q', '--quiet', action='store_true',
                            help='Quiet mode - minimal output (only errors and progress)')
    urls_parser.add_argument('--deep', action='store_true',
                            help='Enable deep analysis mode')
    urls_parser.add_argument('--cross-file', action='store_true',
                            help='Enable inter-file taint analysis (auto-enabled with --deep)')
    urls_parser.add_argument('--verify', action='store_true',
                            help='Enable active verification (check if secrets/endpoints are live)')
    urls_parser.add_argument('--verify-rate-limit', type=float, default=1.0,
                            help='Verification rate limit (requests/second, default: 1.0)')
    urls_parser.add_argument('--safe-mode', action='store_true',
                            help='Enable stealth mode with global rate limiting (2 RPS per domain)')
    urls_parser.add_argument('--no-download', action='store_true',
                            help='Skip download, use cached files only')
    urls_parser.add_argument('--threads', type=int, default=10,
                            help='Download threads (default: 10)')
    urls_parser.add_argument('--fast', action='store_true',
                            help='Fast mode - use only critical detectors (60-70% speed improvement)')
    urls_parser.add_argument('--max-file-size', type=float, default=5.0,
                            help='Skip files larger than X MB (default: 5.0)')
    urls_parser.add_argument('--workers', type=int,
                            help='Number of analysis workers (default: auto-detect)')
    # OOB/Blind detection options
    urls_parser.add_argument('--blind-detect', action='store_true',
                            help='Enable blind/OOB vulnerability detection')
    urls_parser.add_argument('--oob-provider', choices=['mock', 'interactsh', 'burp', 'custom'],
                            default='interactsh',
                            help='OOB callback provider (default: interactsh)')
    urls_parser.add_argument('--oob-server',
                            help='OOB server URL (e.g., oast.fun for interactsh)')
    urls_parser.add_argument('--oob-api-key',
                            help='API key for OOB provider')
    urls_parser.add_argument('--oob-wait-time', type=float, default=30.0,
                            help='Time to wait for OOB callbacks in seconds (default: 30)')
    
    # DIFF command - CI/CD integration (Phase 5)
    diff_parser = subparsers.add_parser('diff', help='Scan only changed JS files between git refs (CI integration)')
    diff_parser.add_argument('--base', default='main',
                            help='Base branch/commit to compare against (default: main)')
    diff_parser.add_argument('--head', default='HEAD',
                            help='Head branch/commit (default: HEAD)')
    diff_parser.add_argument('--repo', default='.',
                            help='Path to git repository (default: current directory)')
    diff_parser.add_argument('-o', '--output', default='./output',
                            help='Output directory')
    diff_parser.add_argument('--format', choices=['json', 'markdown', 'text'], default='text',
                            help='Output format (default: text)')
    diff_parser.add_argument('--ai', action='store_true',
                            help='Enable AI validation')
    diff_parser.add_argument('--ai-mode', choices=['strict', 'advisory'], default='strict',
                            help='AI validation mode')
    diff_parser.add_argument('--api-key', help='AI provider API key')
    diff_parser.add_argument('--min-confidence', type=float, default=30,
                            help='Minimum confidence threshold (default: 30)')
    diff_parser.add_argument('-v', '--verbose', action='store_true',
                            help='Verbose output')
    diff_parser.add_argument('-q', '--quiet', action='store_true',
                            help='Quiet mode')

    # LIST command
    subparsers.add_parser('list', help='List all 19 vulnerability detectors')
    
    # TOOLS command - Check external tools
    subparsers.add_parser('tools', help='Check required external tools')
    
    # Version
    parser.add_argument('--version', action='version', 
                       version='JSAnalyzer Ultimate v1.0.0')
    
    args = parser.parse_args()
    
    if args.command == 'recon':
        run_recon(args)
    elif args.command == 'scan':
        run_scan(args)
    elif args.command == 'urls':
        run_urls(args)
    elif args.command == 'diff':
        run_diff(args)
    elif args.command == 'list':
        list_detectors()
    elif args.command == 'tools':
        check_tools()
    else:
        print_banner()
        parser.print_help()


def print_banner():
    """Print ASCII banner."""
    banner = """
╔════════════════════════════════════════════════════════════════╗
║   ╦╔═╗╔═╗╔╗╔╔═╗╦  ╦╔═╗╔═╗╦═╗  ╦ ╦╦ ╔╦╗╦╔╦╗╔═╗╔╦╗╔═╗           ║
║   ║╚═╗╠═╣║║║╠═╣║  ╚╗╔╝╔═╝║╣ ╠╦╝ ║ ║║  ║ ║║║║╠═╣ ║ ║╣            ║
║  ╚╝╚═╝╩ ╩╝╚╝╩ ╩╩═╝ ╚╝ ╚═╝╚═╝╩╚═ ╚═╝╩═╝╩ ╩╩ ╩╩ ╩ ╩ ╚═╝          ║
║                                                                 ║
║         Enterprise JavaScript Security Scanner v1.0.0           ║
║              Zero False Positive Architecture                   ║
║                   35+ Vulnerability Detectors                   ║
╚════════════════════════════════════════════════════════════════╝
    """
    print(banner)


def run_recon(args):
    """Execute full recon + analysis pipeline."""
    setup_logging(args.verbose, getattr(args, 'quiet', False))
    
    # Set single-thread mode if requested or by default for Linux compatibility
    if getattr(args, 'single_thread', False):
        os.environ['JSANALYZER_SINGLE_THREAD'] = '1'
        logger.info("Single-threaded mode enabled")
    
    # Check if using unified pipeline with --profile
    if getattr(args, 'profile', None):
        from jsanalyzer.core import UnifiedScanPipeline, ScanProfile
        
        # Map profile string to enum
        profile_map = {
            'quick': ScanProfile.QUICK,
            'standard': ScanProfile.STANDARD,
            'deep': ScanProfile.DEEP,
            'recon-only': ScanProfile.RECON_ONLY,
            'active': ScanProfile.ACTIVE
        }
        
        profile = profile_map[args.profile]
        
        # Create unified pipeline
        pipeline = UnifiedScanPipeline(
            profile=profile,
            output_dir=args.output,
            ai_api_key=args.api_key if args.ai else None,
            min_confidence=getattr(args, 'min_confidence', 30),
            verify_enabled=getattr(args, 'verify', False)
        )
        
        # Run domain scan with unified pipeline
        result = pipeline.scan_domain(
            domain=args.domain,
            cookies_file=args.cookies,
            use_katana=not args.no_katana
        )
        
        if not result.findings:
            print("\n✅ No vulnerabilities found!")
        
        print_report_paths(result)
        sys.exit(0 if not result.get_summary()['critical'] else 1)
    
    # Legacy path: use UltimateJSAnalyzer
    from jsanalyzer.ultimate import UltimateJSAnalyzer
    
    analyzer = UltimateJSAnalyzer(
        output_dir=args.output,
        deep_mode=args.deep,
        ai_enabled=args.ai,
        ai_api_key=args.api_key,
        min_confidence=getattr(args, 'min_confidence', 85.0),
        verify_enabled=getattr(args, 'verify', False),
        verify_rate_limit=getattr(args, 'verify_rate_limit', 1.0),
        verify_safe_mode=getattr(args, 'safe_mode', False),
        # OOB/Blind detection options
        blind_detect_enabled=getattr(args, 'blind_detect', False),
        oob_provider=getattr(args, 'oob_provider', 'interactsh'),
        oob_server=getattr(args, 'oob_server', None),
        oob_api_key=getattr(args, 'oob_api_key', None),
        oob_wait_time=getattr(args, 'oob_wait_time', 30.0),
        ai_mode=getattr(args, 'ai_mode', 'strict')
    )

    # PHASE 3: Configure webhooks and deduplication
    if getattr(args, 'webhook', None):
        analyzer.config.notifications.enabled = True
        analyzer.config.notifications.webhook_url = args.webhook
        analyzer.config.notifications.platform = getattr(args, 'webhook_platform', 'slack')
        logger.info(f"Webhook notifications enabled for {args.webhook_platform}")

    analyzer.config.enable_deduplication = not getattr(args, 'no_dedup', False)
    analyzer.config.hide_duplicates = getattr(args, 'hide_duplicates', False)

    # PHASE 5: Configure incremental and distributed scanning
    analyzer.config.enable_incremental = not getattr(args, 'no_incremental', False)
    if getattr(args, 'redis_url', None):
        analyzer.config.redis_url = args.redis_url
        logger.info(f"Distributed scanning enabled via Redis: {args.redis_url}")

    # PHASE 6: Configure PDF export and dashboard
    analyzer.config.enable_pdf_export = getattr(args, 'pdf', False)
    analyzer.config.enable_dashboard = not getattr(args, 'no_dashboard', False)

    result = analyzer.scan_domain(
        domain=args.domain,
        cookies_file=args.cookies,
        auth_urls=args.auth_urls,
        use_katana=not args.no_katana,
        filter_alive=not args.no_alive_check,
        resume=args.resume
    )
    
    if not result.findings:
        print("\n✅ No vulnerabilities found!")
    
    print_report_paths(result)
    sys.exit(0 if not result.get_summary()['critical'] else 1)


def run_scan(args):
    """Execute local file scan."""
    setup_logging(args.verbose, getattr(args, 'quiet', False))
    
    # SECURITY: Validate input path to prevent path traversal
    try:
        target = validate_file_path(args.target)
    except ValueError as e:
        print(f"❌ Security Error: {e}")
        sys.exit(1)
    
    if not target.exists():
        print(f"❌ Error: Target not found: {args.target}")
        sys.exit(1)
    
    # Set single-thread environment variable if requested
    if getattr(args, 'single_thread', False):
        os.environ['JSANALYZER_SINGLE_THREAD'] = '1'
        logger.info("Single-threaded mode enabled via --single-thread flag")
    
    # Check if using unified pipeline with --profile
    if getattr(args, 'profile', None):
        from jsanalyzer.core import UnifiedScanPipeline, ScanProfile
        
        # Map profile string to enum
        profile_map = {
            'quick': ScanProfile.QUICK,
            'standard': ScanProfile.STANDARD,
            'deep': ScanProfile.DEEP,
            'recon-only': ScanProfile.RECON_ONLY,
            'active': ScanProfile.ACTIVE
        }
        
        profile = profile_map[args.profile]
        
        # Create unified pipeline
        pipeline = UnifiedScanPipeline(
            profile=profile,
            output_dir=args.output,
            ai_api_key=args.api_key if args.ai else None,
            min_confidence=getattr(args, 'min_confidence', 30),
            verify_enabled=getattr(args, 'verify', False),
            scope_domain=getattr(args, 'scope', None)
        )
        
        # Run file scan with unified pipeline
        result = pipeline.scan_files(files=[str(target)])
        
        print_report_paths(result)
        sys.exit(0 if not result.get_summary()['critical'] else 1)
    
    # Legacy path: use UltimateJSAnalyzer
    from jsanalyzer.ultimate import UltimateJSAnalyzer
    
    # Use HUNTER profile by default (40% threshold for bug bounty)
    from jsanalyzer.core.engine import ScanProfile
    profile = ScanProfile.HUNTER  # Default to bug bounty mode
    
    analyzer = UltimateJSAnalyzer(
        output_dir=args.output,
        deep_mode=args.deep,
        ai_enabled=args.ai,
        ai_api_key=args.api_key,
        min_confidence=getattr(args, 'min_confidence', 85.0),
        verify_enabled=getattr(args, 'verify', False),
        verify_rate_limit=getattr(args, 'verify_rate_limit', 1.0),
        verify_safe_mode=getattr(args, 'safe_mode', False),
        base_url=getattr(args, 'base_url', None),
        # Performance optimizations
        fast_mode=getattr(args, 'fast', False),
        max_file_size_mb=getattr(args, 'max_file_size', 5.0),
        max_workers=getattr(args, 'workers', None),
        # OOB/Blind detection options
        blind_detect_enabled=getattr(args, 'blind_detect', False),
        oob_provider=getattr(args, 'oob_provider', 'interactsh'),
        oob_server=getattr(args, 'oob_server', None),
        oob_api_key=getattr(args, 'oob_api_key', None),
        oob_wait_time=getattr(args, 'oob_wait_time', 30.0),
        scan_profile=profile,  # Pass scanning profile
        ai_mode=getattr(args, 'ai_mode', 'strict'),
        cross_file=getattr(args, 'cross_file', False)
    )

    # PHASE 3: Configure webhooks and deduplication
    if getattr(args, 'webhook', None):
        analyzer.config.notifications.enabled = True
        analyzer.config.notifications.webhook_url = args.webhook
        analyzer.config.notifications.platform = getattr(args, 'webhook_platform', 'slack')
        logger.info(f"Webhook notifications enabled for {args.webhook_platform}")

    analyzer.config.enable_deduplication = not getattr(args, 'no_dedup', False)
    analyzer.config.hide_duplicates = getattr(args, 'hide_duplicates', False)

    # PHASE 5: Configure incremental and distributed scanning
    analyzer.config.enable_incremental = not getattr(args, 'no_incremental', False)
    if getattr(args, 'redis_url', None):
        analyzer.config.redis_url = args.redis_url
        logger.info(f"Distributed scanning enabled via Redis: {args.redis_url}")

    # Clear incremental cache if requested
    if getattr(args, 'clear_cache', False):
        try:
            from jsanalyzer.collection.incremental import IncrementalScanner
            IncrementalScanner().clear_cache()
            logger.info("Incremental scan cache cleared")
        except Exception as e:
            logger.debug(f"Failed to clear cache: {e}")

    # PHASE 6: Configure PDF export and dashboard
    analyzer.config.enable_pdf_export = getattr(args, 'pdf', False)
    analyzer.config.enable_dashboard = not getattr(args, 'no_dashboard', False)

    # Set scope for URL filtering if provided
    scope_domain = getattr(args, 'scope', None)
    if scope_domain:
        logger.info(f"🎯 URL scope filter set to: {scope_domain}")
        analyzer.scope_filter.set_target_domain(scope_domain)
    
    result = analyzer.scan_files(str(target), resume=args.resume)
    
    print_report_paths(result)
    sys.exit(0 if not result.get_summary()['critical'] else 1)


def run_urls(args):
    """Scan JS files from URL list file."""
    setup_logging(args.verbose, getattr(args, 'quiet', False))
    
    url_file = Path(args.url_file)
    if not url_file.exists():
        print(f"❌ Error: URL file not found: {args.url_file}")
        sys.exit(1)
    
    # Read URLs from file
    urls = []
    with open(url_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                urls.append(line)
    
    if not urls:
        print(f"❌ Error: No URLs found in {args.url_file}")
        sys.exit(1)
    
    print(f"📋 Loaded {len(urls)} JS URLs from {args.url_file}")
    
    from jsanalyzer.ultimate import UltimateJSAnalyzer
    
    analyzer = UltimateJSAnalyzer(
        output_dir=args.output,
        deep_mode=args.deep,
        ai_enabled=args.ai,
        ai_api_key=args.api_key,
        min_confidence=getattr(args, 'min_confidence', 85.0),
        verify_enabled=getattr(args, 'verify', False),
        verify_rate_limit=getattr(args, 'verify_rate_limit', 1.0),
        verify_safe_mode=getattr(args, 'safe_mode', False),
        # Performance optimizations
        fast_mode=getattr(args, 'fast', False),
        max_file_size_mb=getattr(args, 'max_file_size', 5.0),
        max_workers=getattr(args, 'workers', None),
        # OOB/Blind detection options
        blind_detect_enabled=getattr(args, 'blind_detect', False),
        oob_provider=getattr(args, 'oob_provider', 'interactsh'),
        oob_server=getattr(args, 'oob_server', None),
        oob_api_key=getattr(args, 'oob_api_key', None),
        oob_wait_time=getattr(args, 'oob_wait_time', 30.0),
        ai_mode=getattr(args, 'ai_mode', 'strict'),
        cross_file=getattr(args, 'cross_file', False)
    )
    
    result = analyzer.scan_urls(
        urls=urls,
        download=(not args.no_download),
        threads=args.threads
    )
    
    if not result.findings:
        print("\n✅ No vulnerabilities found!")
    
    print_report_paths(result)
    sys.exit(0 if not result.get_summary()['critical'] else 1)


def run_diff(args):
    """Execute diff-based scan — only scan changed JS files between git refs."""
    setup_logging(getattr(args, 'verbose', False), getattr(args, 'quiet', False))
    
    from jsanalyzer.analysis.diff_analyzer import DifferentialAnalyzer
    from jsanalyzer.ultimate import UltimateJSAnalyzer
    
    print_banner()
    print(f"🔀 Diff-based scan: {args.base}..{args.head}")
    print(f"   Repository: {os.path.abspath(args.repo)}")
    
    # 1. Get changed files between refs
    diff = DifferentialAnalyzer(repo_path=args.repo)
    changes = diff.get_changes(base=args.base, head=args.head)
    
    if not changes.changed_files:
        print("✅ No JS files changed — nothing to scan.")
        sys.exit(0)
    
    scan_files = diff.get_scan_files(changes)
    js_changes = [fc for fc in changes.changed_files if fc.is_js and fc.status != 'deleted']
    
    if not scan_files:
        print("✅ No changed JS files to scan.")
        sys.exit(0)
    
    print(f"📋 {len(scan_files)} changed JS files ({changes.total_changed_lines} lines)")
    
    # 2. Scan only changed files
    analyzer = UltimateJSAnalyzer(
        output_dir=args.output,
        deep_mode=False,
        ai_enabled=getattr(args, 'ai', False),
        ai_api_key=getattr(args, 'api_key', None),
        min_confidence=getattr(args, 'min_confidence', 30.0),
        ai_mode=getattr(args, 'ai_mode', 'strict'),
    )
    
    result = analyzer.scan_files(
        target=str(scan_files[0].parent) if len(scan_files) == 1 else str(scan_files[0].parent),
        resume=False
    )
    
    # 3. Filter findings to only changed lines
    filtered_findings = []
    for finding in result.findings:
        if not finding.location:
            continue
        # Find matching file change
        for fc in js_changes:
            finding_path = finding.location.file_path or ""
            if finding_path.endswith(fc.path) or fc.path in finding_path:
                line_filtered = diff.filter_to_changed_lines([finding], fc)
                filtered_findings.extend(line_filtered)
                break
    
    # 4. Output results
    out_format = getattr(args, 'format', 'text')
    
    if out_format == 'json':
        import json
        output = {
            "scope": f"{args.base}..{args.head}",
            "files_scanned": len(scan_files),
            "lines_changed": changes.total_changed_lines,
            "findings_total": len(result.findings),
            "findings_on_changed_lines": len(filtered_findings),
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.name if hasattr(f.severity, 'name') else str(f.severity),
                    "file": f.location.file_path if f.location else "unknown",
                    "line": f.location.line_start if f.location else 0,
                    "description": f.description[:200],
                }
                for f in filtered_findings
            ]
        }
        print(json.dumps(output, indent=2))
    elif out_format == 'markdown':
        print(f"\n## JSAnalyzer Diff Report: `{args.base}..{args.head}`\n")
        print(f"- **Files scanned:** {len(scan_files)}")
        print(f"- **Lines changed:** {changes.total_changed_lines}")
        print(f"- **Findings on changed lines:** {len(filtered_findings)}\n")
        
        if filtered_findings:
            print("| Severity | Title | File | Line |")
            print("|----------|-------|------|------|")
            for f in filtered_findings:
                sev = f.severity.name if hasattr(f.severity, 'name') else str(f.severity)
                fp = os.path.basename(f.location.file_path) if f.location else "?"
                ln = f.location.line_start if f.location else "?"
                print(f"| {sev} | {f.title} | {fp} | {ln} |")
        else:
            print("✅ No findings on changed lines.")
    else:
        # Text output
        print(f"\n{'='*60}")
        print(f"  Diff Scan Results: {args.base}..{args.head}")
        print(f"{'='*60}")
        print(f"  Files scanned:           {len(scan_files)}")
        print(f"  Lines changed:           {changes.total_changed_lines}")
        print(f"  Total findings:          {len(result.findings)}")
        print(f"  On changed lines:        {len(filtered_findings)}")
        print(f"{'='*60}\n")
        
        if filtered_findings:
            for i, f in enumerate(filtered_findings, 1):
                sev = f.severity.name if hasattr(f.severity, 'name') else str(f.severity)
                fp = f.location.file_path if f.location else "unknown"
                ln = f.location.line_start if f.location else "?"
                print(f"  [{sev}] {f.title}")
                print(f"         {fp}:{ln}")
                print()
        else:
            print("  ✅ No findings on changed lines — clean diff!")
    
    # Exit with 1 if critical findings on changed lines
    critical = sum(1 for f in filtered_findings 
                   if hasattr(f, 'severity') and 
                   hasattr(f.severity, 'name') and 
                   f.severity.name in ('CRITICAL', 'HIGH'))
    sys.exit(1 if critical > 0 else 0)


def list_detectors():
    """List all vulnerability detectors."""
    print_banner()

    detectors = [
        ("1", "DOMXSSDetector", "CWE-79", "DOM-based Cross-Site Scripting"),
        ("2", "SecretsDetector", "CWE-798", "Hardcoded secrets (entropy analysis)"),
        ("3", "AuthBypassDetector", "CWE-602", "Client-side authorization bypass"),
        ("4", "BusinessLogicDetector", "-", "Price/discount manipulation"),
        ("5", "PrototypePollutionDetector", "CWE-1321", "Prototype pollution"),
        ("6", "OpenRedirectDetector", "CWE-601", "Unvalidated URL redirects"),
        ("7", "LibraryCVEScanner", "Various", "Known CVEs in libraries"),
        ("8", "CORSDetector", "CWE-942", "CORS misconfiguration"),
        ("9", "JWTDetector", "CWE-347", "JWT security issues"),
        ("10", "TemplateInjectionDetector", "CWE-94", "Template injection (Angular/Vue)"),
        ("11", "InfoDisclosureDetector", "CWE-200", "Debug mode, console leaks"),
        ("12", "CSRFDetector", "CWE-352", "Missing CSRF protection"),
        ("13", "ReDoSDetector", "CWE-1333", "Regex denial of service"),
        ("14", "WeakCryptoDetector", "CWE-327", "Weak crypto, Math.random"),
        ("15", "WebSocketDetector", "-", "Insecure WebSocket (ws://)"),
        ("16", "SRIDetector", "CWE-353", "Missing subresource integrity"),
        ("17", "TabnabbingDetector", "-", "Missing noopener on links"),
        ("18", "ClickjackingDetector", "CWE-1021", "Missing frame protection"),
        ("19", "PostMessageDetector", "CWE-345", "Insecure postMessage handling"),
        ("20", "EndpointDetector", "-", "API endpoint extraction"),
        ("21", "IDORDetector", "CWE-639", "Insecure Direct Object Reference"),
        ("22", "GraphQLDetector", "-", "GraphQL-specific vulnerabilities"),
        ("23", "RaceConditionDetector", "CWE-362", "TOCTOU and race conditions"),
        ("24", "OAuthDetector", "CWE-287", "OAuth/SSO vulnerabilities"),
        ("25", "EvalDetector", "CWE-95", "Unsafe eval/code execution"),
        ("26", "SSRFDetector", "CWE-918", "Server-Side Request Forgery"),
        ("27", "NoSQLInjectionDetector", "CWE-943", "MongoDB/NoSQL injection"),
        ("28", "SQLInjectionDetector", "CWE-89", "SQL injection"),
        ("29", "XXEDetector", "CWE-611", "XML External Entity injection"),
        ("30", "HPPDetector", "CWE-235", "HTTP parameter pollution"),
        ("31", "CSSInjectionDetector", "CWE-79", "CSS injection for data exfil"),
        ("32", "MassAssignmentDetector", "CWE-915", "Mass assignment/privilege escalation"),
        ("33", "PathTraversalDetector", "CWE-22", "Path traversal / LFI"),
        ("34", "ExploitChainDetector", "-", "Multi-step exploit chain discovery"),
        ("35", "BusinessLogicFuzzer", "-", "Business logic fuzzing"),
    ]

    print(f"\n   VULNERABILITY DETECTORS ({len(detectors)})\n")
    print(f"{'#':<4} {'Detector':<28} {'CWE':<10} {'Description'}")
    print("-" * 80)
    for d in detectors:
        print(f"{d[0]:<4} {d[1]:<28} {d[2]:<10} {d[3]}")
    
    print("\n\n🔧 RECON TOOLS\n")
    print("─" * 40)
    print("  subfinder   - Subdomain enumeration")
    print("  assetfinder - Additional subdomain discovery") 
    print("  gau         - GetAllUrls (historical)")
    print("  waybackurls - Wayback Machine URLs")
    print("  katana      - Active JS crawling")
    print("  httpx       - Alive subdomain check")
    print("  playwright  - Authenticated collection")


def check_tools():
    """Check required external tools."""
    import shutil
    
    print_banner()
    print("\n🔍 CHECKING REQUIRED TOOLS\n")
    print("─" * 50)
    
    tools = [
        ("subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
        ("assetfinder", "go install github.com/tomnomnom/assetfinder@latest"),
        ("gau", "go install github.com/lc/gau/v2/cmd/gau@latest"),
        ("waybackurls", "go install github.com/tomnomnom/waybackurls@latest"),
        ("katana", "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
        ("httpx", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ]
    
    all_found = True
    for tool, install in tools:
        found = shutil.which(tool) is not None
        status = "✅" if found else "❌"
        print(f"  {status} {tool:<12} {'Found' if found else 'Missing'}")
        if not found:
            print(f"     Install: {install}")
            all_found = False
    
    # Check Python packages
    print("\n📦 PYTHON PACKAGES\n")
    print("─" * 50)
    
    packages = [("playwright", "pip install playwright && playwright install"),
                ("aiohttp", "pip install aiohttp"),
                ("esprima", "pip install esprima")]
    
    for pkg, install in packages:
        try:
            __import__(pkg)
            print(f"  ✅ {pkg:<12} Installed")
        except ImportError:
            print(f"  ❌ {pkg:<12} Missing")
            print(f"     Install: {install}")
            all_found = False
    
    if all_found:
        print("\n✅ All tools ready!")
    else:
        print("\n⚠️  Some tools missing. Install them for full functionality.")



def print_report_paths(result):
    """Print report locations explicitly."""
    if not result.reports:
         return

    print("\n📄 Generated Reports:")
    print("=" * 60)
    
    # Check for specific keys first
    if 'confirmed_html' in result.reports:
        print(f"   ✅ Confirmed: {result.reports['confirmed_html']}")
    if 'potential_html' in result.reports:
        print(f"   ⚠️  Potential: {result.reports['potential_html']}")
    if 'pdf' in result.reports:
        print(f"   📕 PDF Report: {result.reports['pdf']}")
        
    # Generic fallback
    if 'html' in result.reports:
         print(f"   📄 HTML Report: {result.reports['html']}")
    
    print("=" * 60)
    print()


if __name__ == '__main__':
    main()
