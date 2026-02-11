"""
Subdomain Enumeration Module.
Uses subfinder and assetfinder for comprehensive subdomain discovery.
"""

import logging
import re
import subprocess
import shutil
import tempfile
from typing import List, Set, Optional
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime

# SECURITY: Import IDNA for punycode normalization
try:
    import idna
    HAS_IDNA = True
except ImportError:
    HAS_IDNA = False

logger = logging.getLogger(__name__)

# SECURITY: Valid domain regex (ASCII only after punycode conversion)
DOMAIN_PATTERN = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)


def validate_domain(domain: str) -> bool:
    """
    Validate domain format to prevent command injection.
    
    Includes punycode normalization to prevent IDN homograph attacks
    where unicode characters look like ASCII (e.g., 'аpple.com' with Cyrillic 'а').
    """
    if not domain or len(domain) > 253:
        return False
    
    # SECURITY: Normalize IDN domains to ASCII punycode
    # This prevents homograph attacks like 'аpple.com' (Cyrillic 'а')
    if HAS_IDNA:
        try:
            # Encode to ASCII punycode, then decode back to string
            ascii_domain = idna.encode(domain, uts46=True).decode('ascii')
            return bool(DOMAIN_PATTERN.match(ascii_domain))
        except (idna.core.InvalidCodepoint, idna.core.InvalidCodepointContext, UnicodeError):
            # Invalid IDN - reject it
            logger.warning(f"Invalid IDN domain rejected: {domain}")
            return False
    else:
        # Fallback: only allow pure ASCII domains
        if not domain.isascii():
            logger.warning(f"Non-ASCII domain rejected (idna not installed): {domain}")
            return False
        return bool(DOMAIN_PATTERN.match(domain))


def sanitize_domain_filename(domain: str) -> str:
    """Sanitize domain for use in filename (prevent path traversal)."""
    # Remove any path components
    safe = domain.replace('..', '').replace('/', '_').replace('\\', '_')
    # Only allow alphanumeric, dots, hyphens, underscores
    safe = re.sub(r'[^a-zA-Z0-9._-]', '_', safe)
    # Limit length
    if len(safe) > 100:
        safe = safe[:100]
    return safe


@dataclass
class SubdomainResult:
    """Result of subdomain enumeration."""
    domain: str
    subdomains: Set[str] = field(default_factory=set)
    sources: dict = field(default_factory=dict)
    output_file: Optional[str] = None
    timestamp: str = ""
    
    def __post_init__(self):
        self.timestamp = datetime.now().isoformat()


class SubdomainEnumerator:
    """
    Subdomain enumeration using subfinder and assetfinder.
    
    Features:
    - Parallel execution of multiple tools
    - Deduplication of results
    - Save to file for later use
    """
    
    def __init__(self, output_dir: str = "./output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Check tool availability
        self.tools = {
            "subfinder": self._check_tool("subfinder"),
            "assetfinder": self._check_tool("assetfinder"),
            "amass": self._check_tool("amass"),
            "findomain": self._check_tool("findomain")
        }
        
        available = [k for k, v in self.tools.items() if v]
        logger.info(f"Available subdomain tools: {available}")
    
    def _check_tool(self, tool_name: str) -> bool:
        """Check if tool is installed."""
        return shutil.which(tool_name) is not None
    
    def enumerate(self, domain: str, use_all: bool = True) -> SubdomainResult:
        """
        Enumerate subdomains for a domain.
        
        Args:
            domain: Target domain (e.g., example.com)
            use_all: Use all available tools
        
        Returns:
            SubdomainResult with all discovered subdomains
        """
        # SECURITY: Validate domain to prevent command injection
        if not validate_domain(domain):
            logger.error(f"Invalid domain format: {domain}")
            raise ValueError(f"Invalid domain format: {domain}")
        
        logger.info(f"Starting subdomain enumeration for: {domain}")
        result = SubdomainResult(domain=domain)
        
        # Run subfinder
        if self.tools["subfinder"]:
            subs = self._run_subfinder(domain)
            result.subdomains.update(subs)
            result.sources["subfinder"] = len(subs)
            logger.info(f"Subfinder found: {len(subs)} subdomains")
        
        # Run assetfinder
        if self.tools["assetfinder"]:
            subs = self._run_assetfinder(domain)
            result.subdomains.update(subs)
            result.sources["assetfinder"] = len(subs)
            logger.info(f"Assetfinder found: {len(subs)} subdomains")
        
        # Amass disabled by default (too slow - 10+ min timeout)
        # Uncomment below if you want to use amass:
        # if use_all and self.tools["amass"]:
        #     subs = self._run_amass(domain)
        #     result.subdomains.update(subs)
        #     result.sources["amass"] = len(subs)
        #     logger.info(f"Amass found: {len(subs)} subdomains")
        
        # Save results
        result.output_file = self._save_results(domain, result.subdomains)
        
        logger.info(f"Total unique subdomains: {len(result.subdomains)}")
        return result
    
    def _run_subfinder(self, domain: str) -> Set[str]:
        """Run subfinder and return subdomains."""
        try:
            cmd = ["subfinder", "-d", domain, "-silent", "-all"]
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
            if proc.returncode == 0:
                return set(line.strip() for line in proc.stdout.splitlines() if line.strip())
        except subprocess.TimeoutExpired:
            logger.warning("Subfinder timed out")
        except Exception as e:
            logger.error(f"Subfinder error: {e}")
        return set()
    
    def _run_assetfinder(self, domain: str) -> Set[str]:
        """Run assetfinder and return subdomains."""
        try:
            cmd = ["assetfinder", "--subs-only", domain]
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
            if proc.returncode == 0:
                return set(line.strip() for line in proc.stdout.splitlines() if line.strip())
        except subprocess.TimeoutExpired:
            logger.warning("Assetfinder timed out")
        except Exception as e:
            logger.error(f"Assetfinder error: {e}")
        return set()
    
    def _run_amass(self, domain: str) -> Set[str]:
        """Run amass passive enumeration."""
        try:
            cmd = ["amass", "enum", "-passive", "-d", domain, "-silent"]
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            if proc.returncode == 0:
                return set(line.strip() for line in proc.stdout.splitlines() if line.strip())
        except Exception as e:
            logger.error(f"Amass error: {e}")
        return set()
    
    def _save_results(self, domain: str, subdomains: Set[str]) -> str:
        """Save subdomains to file (with path traversal protection)."""
        # SECURITY: Sanitize domain for filename
        safe_domain = sanitize_domain_filename(domain)
        filename = self.output_dir / f"{safe_domain}_subdomains.txt"
        
        # SECURITY: Verify path stays in output_dir
        resolved = filename.resolve()
        if not str(resolved).startswith(str(self.output_dir.resolve())):
            logger.error(f"Path traversal attempt detected: {domain}")
            filename = self.output_dir / "subdomains.txt"
        
        with open(filename, 'w') as f:
            for sub in sorted(subdomains):
                # SECURITY: Only write valid subdomain lines
                if validate_domain(sub):
                    f.write(f"{sub}\n")
        logger.info(f"Saved {len(subdomains)} subdomains to {filename}")
        return str(filename)
    
    def load_subdomains(self, filepath: str) -> Set[str]:
        """Load subdomains from file."""
        try:
            with open(filepath, 'r') as f:
                return set(line.strip() for line in f if line.strip())
        except Exception as e:
            logger.error(f"Error loading subdomains: {e}")
            return set()
    
    def filter_alive(self, subdomains: Set[str]) -> Set[str]:
        """Filter to only alive subdomains using httpx (if available)."""
        if not shutil.which("httpx"):
            logger.warning("httpx not available, skipping alive check")
            return subdomains
        
        try:
            # SECURITY: Use proper secure temp file instead of predictable path
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
                temp_file = tf.name
                for sub in subdomains:
                    # SECURITY: Only write valid subdomains
                    if validate_domain(sub):
                        tf.write(f"{sub}\n")
            
            try:
                cmd = ["httpx", "-l", temp_file, "-silent", "-threads", "50"]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
                
                alive = set()
                for line in proc.stdout.splitlines():
                    # Extract domain from URL
                    line = line.strip()
                    if line.startswith("http"):
                        line = line.replace("https://", "").replace("http://", "")
                        line = line.split("/")[0]
                    alive.add(line)
                
                logger.info(f"Alive subdomains: {len(alive)} / {len(subdomains)}")
                return alive
            finally:
                # SECURITY: Always clean up temp file
                import os
                try:
                    os.unlink(temp_file)
                except OSError:
                    pass
        except Exception as e:
            logger.error(f"httpx error: {e}")
            return subdomains
