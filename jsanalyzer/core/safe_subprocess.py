"""
Safe subprocess execution with input validation and resource limits.
Prevents command injection, resource exhaustion, and hanging processes.
"""

import subprocess
import shlex
import re
import os
from typing import List, Optional, Dict, Any
from pathlib import Path
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Result of a safe subprocess execution."""
    stdout: str
    stderr: str
    returncode: int
    timeout: bool
    command: List[str]


class ProcessSecurityError(Exception):
    """Raised when subprocess security validation fails."""
    pass


class SafeSubprocessManager:
    """
    Secure subprocess executor with:
    - Command allowlisting
    - Argument validation
    - Resource limits (timeout, memory, CPU)
    - No shell=True (prevents injection)
    - Signal handling for cleanup
    """
    
    # Allowed external tools (allowlist approach)
    ALLOWED_COMMANDS = {
        'gau', 'waybackurls', 'gospider', 'subjs', 
        'nuclei', 'httpx', 'katana', 'hakrawler'
    }
    
    # Validation patterns for different argument types
    VALIDATORS = {
        'domain': re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'),
        'url': re.compile(r'^https?://[^\s<>"{}|\\^`\[\]]+$'),
        'file_path': re.compile(r'^[a-zA-Z0-9_\-./\\:]+$'),
        'alphanumeric': re.compile(r'^[a-zA-Z0-9_\-]+$'),
    }
    
    def __init__(
        self, 
        default_timeout: int = 300,
        max_output_size: int = 100 * 1024 * 1024,  # 100MB
        allowed_commands: Optional[set] = None
    ):
        self.default_timeout = default_timeout
        self.max_output_size = max_output_size
        self.allowed_commands = allowed_commands or self.ALLOWED_COMMANDS.copy()
        
    def validate_command(self, command: str) -> None:
        """
        Validate that command is in allowlist.
        
        Args:
            command: Base command name (e.g., 'gau')
            
        Raises:
            ProcessSecurityError: If command not allowed
        """
        if command not in self.allowed_commands:
            raise ProcessSecurityError(
                f"Command '{command}' not in allowlist. "
                f"Allowed: {', '.join(sorted(self.allowed_commands))}"
            )
    
    def validate_argument(self, arg: str, arg_type: str = 'alphanumeric') -> str:
        """
        Validate and sanitize argument.
        
        Args:
            arg: Argument value
            arg_type: Type of validation ('domain', 'url', 'file_path', 'alphanumeric')
            
        Returns:
            Validated argument
            
        Raises:
            ProcessSecurityError: If validation fails
        """
        if arg_type not in self.VALIDATORS:
            raise ProcessSecurityError(f"Unknown validator type: {arg_type}")
        
        if not self.VALIDATORS[arg_type].match(arg):
            raise ProcessSecurityError(
                f"Argument '{arg}' failed {arg_type} validation. "
                f"Pattern: {self.VALIDATORS[arg_type].pattern}"
            )
        
        # Additional length check
        if len(arg) > 2048:
            raise ProcessSecurityError(f"Argument too long: {len(arg)} bytes")
        
        return arg
    
    def build_command(
        self, 
        base_command: str, 
        args: List[tuple],  # [(value, type), ...]
        flags: Optional[List[str]] = None
    ) -> List[str]:
        """
        Build validated command list.
        
        Args:
            base_command: Command name (e.g., 'gau')
            args: List of (argument, validation_type) tuples
            flags: Optional list of flags (e.g., ['--verbose'])
            
        Returns:
            List of command components for subprocess
            
        Example:
            build_command('gau', [('example.com', 'domain')], ['--subs'])
            # Returns: ['gau', '--subs', 'example.com']
        """
        self.validate_command(base_command)
        
        # Find command in PATH
        cmd_path = self._find_command(base_command)
        if not cmd_path:
            raise ProcessSecurityError(f"Command '{base_command}' not found in PATH")
        
        command = [cmd_path]
        
        # Add flags (validate structure)
        if flags:
            for flag in flags:
                if not flag.startswith('-') or len(flag) > 50:
                    raise ProcessSecurityError(f"Invalid flag: {flag}")
                command.append(flag)
        
        # Add validated arguments
        for arg_value, arg_type in args:
            validated = self.validate_argument(arg_value, arg_type)
            command.append(validated)
        
        return command
    
    def _find_command(self, command: str) -> Optional[str]:
        """Find command in PATH."""
        try:
            if os.name == 'nt':  # Windows
                result = subprocess.run(
                    ['where', command],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
            else:  # Unix-like
                result = subprocess.run(
                    ['which', command],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
            if result.returncode == 0:
                return result.stdout.strip().split('\n')[0]
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return None
    
    def run(
        self,
        command: List[str],
        timeout: Optional[int] = None,
        input_data: Optional[str] = None,
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None
    ) -> CommandResult:
        """
        Execute command safely with resource limits.
        
        Args:
            command: Validated command list
            timeout: Execution timeout in seconds
            input_data: Optional stdin data
            cwd: Working directory
            env: Environment variables (merged with current)
            
        Returns:
            CommandResult with output
            
        Raises:
            ProcessSecurityError: On validation failures
            subprocess.TimeoutExpired: On timeout
        """
        timeout = timeout or self.default_timeout
        
        # Build safe environment
        safe_env = dict(os.environ) if env is None else {**os.environ, **env}
        
        # Remove dangerous env vars
        for dangerous in ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH']:
            safe_env.pop(dangerous, None)
        
        logger.info(f"Executing: {' '.join(command)}")
        
        timeout_occurred = False
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE if input_data else None,
                cwd=cwd,
                env=safe_env,
                shell=False,  # CRITICAL: Never use shell=True
                text=True,
                # Resource limits (Unix only)
                preexec_fn=self._set_resource_limits if os.name != 'nt' else None
            )
            
            stdout, stderr = process.communicate(
                input=input_data,
                timeout=timeout
            )
            
            # Check output size
            if len(stdout) > self.max_output_size:
                raise ProcessSecurityError(
                    f"Output size {len(stdout)} exceeds limit {self.max_output_size}"
                )
            
            return CommandResult(
                stdout=stdout,
                stderr=stderr,
                returncode=process.returncode,
                timeout=False,
                command=command
            )
            
        except subprocess.TimeoutExpired:
            logger.warning(f"Command timeout after {timeout}s: {command[0]}")
            process.kill()
            process.wait(timeout=5)
            stdout, stderr = process.communicate()
            timeout_occurred = True
            
            return CommandResult(
                stdout=stdout or "",
                stderr=stderr or f"Timeout after {timeout}s",
                returncode=-1,
                timeout=True,
                command=command
            )
        
        except Exception as e:
            logger.error(f"Command execution failed: {e}")
            raise ProcessSecurityError(f"Execution failed: {e}")
    
    @staticmethod
    def _set_resource_limits():
        """Set resource limits for child process (Unix only)."""
        try:
            import resource
            
            # CPU time limit: 5 minutes
            resource.setrlimit(resource.RLIMIT_CPU, (300, 300))
            
            # Memory limit: 2GB
            resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
            
            # File size limit: 500MB
            resource.setrlimit(resource.RLIMIT_FSIZE, (500 * 1024**2, 500 * 1024**2))
        except ImportError:
            pass  # Windows doesn't have resource module


class ReconRunner:
    """High-level interface for running recon tools safely."""
    
    def __init__(self):
        self.subprocess_mgr = SafeSubprocessManager(default_timeout=600)
    
    def run_gau(self, domain: str, include_subs: bool = True) -> List[str]:
        """Run gau (getallurls) safely."""
        flags = ['--subs'] if include_subs else []
        command = self.subprocess_mgr.build_command(
            'gau',
            [(domain, 'domain')],
            flags
        )
        
        result = self.subprocess_mgr.run(command)
        
        if result.returncode != 0 and not result.timeout:
            logger.warning(f"gau failed: {result.stderr}")
            return []
        
        urls = [
            line.strip() 
            for line in result.stdout.splitlines() 
            if line.strip().startswith('http')
        ]
        
        logger.info(f"gau found {len(urls)} URLs for {domain}")
        return urls
    
    def run_waybackurls(self, domain: str) -> List[str]:
        """Run waybackurls safely."""
        command = self.subprocess_mgr.build_command(
            'waybackurls',
            [(domain, 'domain')],
            []
        )
        
        result = self.subprocess_mgr.run(command)
        
        if result.returncode != 0 and not result.timeout:
            logger.warning(f"waybackurls failed: {result.stderr}")
            return []
        
        urls = [
            line.strip() 
            for line in result.stdout.splitlines() 
            if line.strip().startswith('http')
        ]
        
        logger.info(f"waybackurls found {len(urls)} URLs for {domain}")
        return urls
    
    def run_gospider(
        self, 
        domain: str, 
        depth: int = 3, 
        concurrent: int = 10
    ) -> Dict[str, Any]:
        """Run gospider safely."""
        command = self.subprocess_mgr.build_command(
            'gospider',
            [(f"https://{domain}", 'url')],
            ['-d', str(depth), '-c', str(concurrent), '-t', '20', '--js']
        )
        
        result = self.subprocess_mgr.run(command, timeout=900)
        
        urls = []
        js_files = []
        forms = []
        
        for line in result.stdout.splitlines():
            line = line.strip()
            if '[url]' in line.lower():
                url = line.split('[url]', 1)[1].strip()
                if url.startswith('http'):
                    urls.append(url)
                    if url.endswith('.js'):
                        js_files.append(url)
            elif '[form]' in line.lower():
                forms.append(line)
        
        logger.info(f"gospider found {len(urls)} URLs, {len(js_files)} JS files")
        
        return {
            'urls': urls,
            'js_files': js_files,
            'forms': forms
        }
    
    def run_subjs(self, domain: str) -> List[str]:
        """Run subjs to find JS files."""
        command = self.subprocess_mgr.build_command('subjs', [], [])
        
        result = self.subprocess_mgr.run(
            command,
            input_data=f"https://{domain}\n"
        )
        
        js_files = [
            line.strip() 
            for line in result.stdout.splitlines() 
            if line.strip().endswith('.js')
        ]
        
        logger.info(f"subjs found {len(js_files)} JS files")
        return js_files
