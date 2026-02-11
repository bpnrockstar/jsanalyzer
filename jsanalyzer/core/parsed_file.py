import logging
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

@dataclass
class ParsedFile:
    """
    Holds the source code and its parsed AST to avoid redundant parsing.
    Uses tree-sitter for JSX support and error-tolerant parsing.
    """
    content: str
    url: str
    file_path: str
    ast: Optional[Dict[str, Any]] = None
    lines: List[str] = field(default_factory=list)
    parsing_error: Optional[str] = None
    parser_backend: Optional[str] = None  # Track which parser was used

    def __post_init__(self):
        self.lines = self.content.split('\n')
        self._parse()

    def _parse(self):
        """Parse content into AST using ASTParser (tree-sitter preferred, esprima fallback)."""
        if not self.content.strip():
            return
            
        try:
            # Use ASTParser which handles tree-sitter (JSX support) and esprima fallback
            from jsanalyzer.analysis.ast_parser import ASTParser
            
            parser = ASTParser()
            self.ast = parser.parse(self.content, tolerant=True)
            self.parser_backend = parser.backend
            
            if self.ast:
                logger.debug(
                    f"Successfully parsed {self.url} using {self.parser_backend} "
                    f"({len(self.lines)} lines)"
                )
            else:
                self.parsing_error = "Parser returned None"
                logger.warning(f"AST parsing failed for {self.url}: {self.parsing_error}")
                
        except Exception as e:
            self.parsing_error = str(e)
            logger.warning(f"AST parsing failed for {self.url}: {e}")
