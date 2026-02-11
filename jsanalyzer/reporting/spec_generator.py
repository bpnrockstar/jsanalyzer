"""
Spec Generator.
Generates Postman Collection and OpenAPI specs from discovered endpoints.
"""

import json
import yaml
import logging
from typing import List, Dict, Any
from pathlib import Path
from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)

class SpecGenerator:
    """
    Generates API specifications from findings.
    """
    
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        
    def generate(self, findings: List[Finding], target_domain: str):
        """Generate specs from endpoint findings."""
        endpoints = set()
        for f in findings:
            if f.metadata and f.metadata.get('type') == 'endpoint':
                path = f.metadata.get('path')
                if path:
                    endpoints.add(path)
                    
        if not endpoints:
            return
            
        self._generate_postman(endpoints, target_domain)
        self._generate_openapi(endpoints, target_domain)
        
    def _generate_postman(self, endpoints: set, target_domain: str):
        """Generate Postman Collection."""
        items = []
        for index, ep in enumerate(endpoints):
            # Clean path
            path_segments = [s for s in ep.strip('/').split('/') if s]
            
            items.append({
                "name": ep,
                "request": {
                    "method": "GET",
                    "header": [],
                    "url": {
                        "raw": f"https://{target_domain}/{ep.lstrip('/')}",
                        "protocol": "https",
                        "host": [target_domain],
                        "path": path_segments
                    }
                },
                "response": []
            })
            
        collection = {
            "info": {
                "name": f"API Scan - {target_domain}",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "item": items
        }
        
        out_file = self.output_dir / f"postman_collection_{target_domain.replace('.', '_')}.json"
        with open(out_file, 'w', encoding='utf-8') as f:
            json.dump(collection, f, indent=4)
        logger.info(f"Generated Postman Collection: {out_file}")

    def _generate_openapi(self, endpoints: set, target_domain: str):
        """Generate OpenAPI (Swagger) Spec."""
        paths = {}
        for ep in endpoints:
            paths[ep] = {
                "get": {
                    "summary": f"Discovered endpoint {ep}",
                    "responses": {
                        "200": {
                            "description": "OK"
                        }
                    }
                }
            }
            
        spec = {
            "openapi": "3.0.0",
            "info": {
                "title": f"API Scan - {target_domain}",
                "version": "1.0.0"
            },
            "servers": [
                {"url": f"https://{target_domain}"}
            ],
            "paths": paths
        }
        
        out_file = self.output_dir / f"openapi_{target_domain.replace('.', '_')}.yaml"
        with open(out_file, 'w', encoding='utf-8') as f:
            yaml.dump(spec, f, sort_keys=False)
        logger.info(f"Generated OpenAPI Spec: {out_file}")
