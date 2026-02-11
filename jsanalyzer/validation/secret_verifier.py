import logging
import secrets
import requests
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


class SecretVerifier:
    """
    Verifies if found secrets are valid by making safe API calls.
    Includes UA randomization and proxy support for resilience.
    """
    
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0"
    ]
    
    def __init__(self, proxies: Optional[Dict[str, str]] = None):
        self.session = requests.Session()
        self.session.timeout = 5.0
        if proxies:
            self.session.proxies.update(proxies)
        
    def _get_headers(self) -> Dict[str, str]:
        """Get randomized headers using cryptographically secure selection."""
        return {
            'User-Agent': secrets.choice(self.USER_AGENTS),
            'Accept': '*/*'
        }

    def verify(self, secret: str, type_hint: str = "") -> Dict[str, Any]:
        """
        Verify a secret.
        Returns result dict: {'valid': bool, 'details': str}
        """
        if not secret or len(secret) < 10:
            return {'valid': False, 'details': 'Too short'}
            
        # Detect type if not provided (simple heuristics)
        if 'AKIA' in secret:
            return self._verify_aws(secret)
        elif secret.startswith('sk_live') or secret.startswith('sk_test'):
            return self._verify_stripe(secret)
        elif secret.startswith('AIza'):
            return self._verify_google_maps(secret)
        # Add more verifiers here
        
        return {'valid': False, 'details': 'Unknown type'}
        
    def _verify_aws(self, key: str) -> Dict[str, Any]:
        """
        Cannot easily verify AWS keys without a secret. 
        We can only check format or if we have a pair.
        So this is limited.
        """
        return {'valid': False, 'details': 'AWS Key ID only (cannot verify without secret)'}
        
    def _verify_stripe(self, key: str) -> Dict[str, Any]:
        """Verify Stripe key."""
        try:
            resp = self.session.get(
                'https://api.stripe.com/v1/charges', 
                auth=(key, ''),
                params={'limit': 1},
                headers=self._get_headers()
            )
            if resp.status_code == 200:
                return {'valid': True, 'details': 'Active Stripe Key'}
            elif resp.status_code == 401:
                return {'valid': False, 'details': 'Invalid Auth'}
            return {'valid': False, 'details': f'Status {resp.status_code}'}
        except Exception as e:
            return {'valid': False, 'details': str(e)}

    def _verify_google_maps(self, key: str) -> Dict[str, Any]:
        """Verify Google Maps API key."""
        try:
            resp = self.session.get(
                f'https://maps.googleapis.com/maps/api/staticmap?center=40.714728,-73.998672&zoom=12&size=400x400&key={key}',
                headers=self._get_headers()
            )
            if resp.status_code == 200:
                return {'valid': True, 'details': 'Active Google Maps Key'}
            elif resp.status_code == 403:
                return {'valid': False, 'details': 'Permission Denied'}
            return {'valid': False, 'details': f'Status {resp.status_code}'}
        except Exception as e:
            return {'valid': False, 'details': str(e)}
