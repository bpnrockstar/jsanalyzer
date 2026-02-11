"""
Source Map Reconstruction Module.
Recover original source code from minified JS using .map files.
"""

import logging
import os
import json
from pathlib import Path
from typing import List, Optional, Dict
import requests

logger = logging.getLogger(__name__)

# Try importing sourcemap, handle if not installed (though we added to requirements)
try:
    import sourcemap
except ImportError:
    sourcemap = None
    logger.warning("sourcemap library not found. Source reconstruction disabled.")

class SourceReconstructor:
    """
    Reconstructs original source code from source maps.
    """
    
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir) / "source_reconstructed"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.session = requests.Session()
        
    def process_file(self, js_file_path: str) -> List[str]:
        """
        Check for source map and reconstruct if available.
        Returns list of paths to reconstructed files (or empty if none).
        """
        if not sourcemap:
            return []
            
        js_path = Path(js_file_path)
        map_path = js_path.with_suffix('.js.map')
        
        # 1. Check local .map file
        if map_path.exists():
            return self._reconstruct_from_map(map_path)
            
        # 2. Check sourceMappingURL comment (simplified)
        # TODO: Implement URL fetching if map is remote but we only have local JS
        # For now, we rely on the map being downloaded alongside or adjacent
        
        return []

    def _reconstruct_from_map(self, map_path: Path) -> List[str]:
        """Parse map file and write sources."""
        reconstructed_files = []
        try:
            with open(map_path, 'r', encoding='utf-8', errors='ignore') as f:
                map_content = f.read()
                
            # Parse map
            # sourcemap lib usage: sourcemap.load(f) or decode
            index = sourcemap.load(open(map_path, 'r', encoding='utf-8'))
            
            # Extract sources
            # The library might be low-level. 
            # If standard sourcemap lib:
            # It allows looking up tokens. To get full source, check 'sourcesContent'
            
            # Manual parsing if lib usage is complex for just extraction
            data = json.loads(map_content)
            sources = data.get('sources', [])
            sources_content = data.get('sourcesContent', [])
            
            if not sources_content:
                logger.debug(f"No sourcesContent in {map_path}")
                return []
                
            for i, src_path in enumerate(sources):
                if i < len(sources_content) and sources_content[i]:
                    content = sources_content[i]
                    # Sanitize path
                    safe_name = Path(src_path).name
                    if not safe_name or safe_name == '.':
                        safe_name = f"source_{i}.js"
                        
                    out_file = self.output_dir / safe_name
                    
                    # Avoid overwriting different files with same name
                    counter = 1
                    while out_file.exists():
                        out_file = self.output_dir / f"{out_file.stem}_{counter}{out_file.suffix}"
                        counter += 1
                        
                    with open(out_file, 'w', encoding='utf-8') as out_f:
                        out_f.write(content)
                        
                    reconstructed_files.append(str(out_file))
                    logger.info(f"Reconstructed: {out_file}")
                    
        except Exception as e:
            logger.debug(f"Failed to reconstruct {map_path}: {e}")
            pass
            
        return reconstructed_files
