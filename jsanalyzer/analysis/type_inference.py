"""
TypeInferenceEngine - Lightweight type inference for JavaScript variables.

Infers types from assignment patterns to disambiguate method names:
- Array.find() vs MongoDB.find()
- String.query() vs DB.query()
- Element.closest() vs something else

Uses pattern matching on right-hand side of assignments to determine types.
No AST required - works on source text for speed.
"""

import logging
from enum import Enum
from typing import Dict, Optional

logger = logging.getLogger(__name__)


class JSType(Enum):
    """JavaScript value types for inference."""
    STRING = "string"
    NUMBER = "number"
    BOOLEAN = "boolean"
    ARRAY = "array"
    OBJECT = "object"
    ELEMENT = "dom_element"
    FUNCTION = "function"
    REGEXP = "regexp"
    DATE = "date"
    MAP = "map"
    SET = "set"
    PROMISE = "promise"
    DB_COLLECTION = "db_collection"
    DB_CLIENT = "db_client"
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    UNKNOWN = "unknown"


# Maps constructor/method patterns to the type they return
# Order matters - more specific patterns should come first
RETURN_TYPE_DB: Dict[str, JSType] = {
    # === Array constructors and methods ===
    "Array.from": JSType.ARRAY,
    "Array.of": JSType.ARRAY,
    "Array.isArray": JSType.BOOLEAN,
    "Object.keys": JSType.ARRAY,
    "Object.values": JSType.ARRAY,
    "Object.entries": JSType.ARRAY,
    "document.querySelectorAll": JSType.ARRAY,

    ".map(": JSType.ARRAY,
    ".filter(": JSType.ARRAY,
    ".slice(": JSType.ARRAY,
    ".concat(": JSType.ARRAY,
    ".flat(": JSType.ARRAY,
    ".flatMap(": JSType.ARRAY,
    ".split(": JSType.ARRAY,
    ".match(": JSType.ARRAY,

    # === String methods ===
    "JSON.stringify": JSType.STRING,
    ".toString(": JSType.STRING,
    ".toLowerCase(": JSType.STRING,
    ".toUpperCase(": JSType.STRING,
    ".trim(": JSType.STRING,
    ".trimStart(": JSType.STRING,
    ".trimEnd(": JSType.STRING,
    ".substring(": JSType.STRING,
    ".substr(": JSType.STRING,
    ".replace(": JSType.STRING,
    ".replaceAll(": JSType.STRING,
    ".join(": JSType.STRING,
    ".charAt(": JSType.STRING,
    ".padStart(": JSType.STRING,
    ".padEnd(": JSType.STRING,
    ".repeat(": JSType.STRING,
    "String(": JSType.STRING,
    "encodeURIComponent(": JSType.STRING,
    "encodeURI(": JSType.STRING,
    "decodeURIComponent(": JSType.STRING,
    "decodeURI(": JSType.STRING,

    # === Number methods ===
    "parseInt(": JSType.NUMBER,
    "parseFloat(": JSType.NUMBER,
    "Number(": JSType.NUMBER,
    "Math.": JSType.NUMBER,
    ".length": JSType.NUMBER,
    ".indexOf(": JSType.NUMBER,
    ".findIndex(": JSType.NUMBER,
    ".lastIndexOf(": JSType.NUMBER,
    ".charCodeAt(": JSType.NUMBER,
    ".codePointAt(": JSType.NUMBER,
    ".search(": JSType.NUMBER,
    "Date.now(": JSType.NUMBER,

    # === Boolean methods ===
    "Boolean(": JSType.BOOLEAN,
    ".includes(": JSType.BOOLEAN,
    ".has(": JSType.BOOLEAN,
    ".startsWith(": JSType.BOOLEAN,
    ".endsWith(": JSType.BOOLEAN,
    ".every(": JSType.BOOLEAN,
    ".some(": JSType.BOOLEAN,
    ".test(": JSType.BOOLEAN,
    "isNaN(": JSType.BOOLEAN,
    "isFinite(": JSType.BOOLEAN,
    "Array.isArray(": JSType.BOOLEAN,

    # === DOM Element ===
    "document.getElementById(": JSType.ELEMENT,
    "document.querySelector(": JSType.ELEMENT,
    "document.createElement(": JSType.ELEMENT,
    ".closest(": JSType.ELEMENT,
    ".parentElement": JSType.ELEMENT,
    ".firstElementChild": JSType.ELEMENT,
    ".lastElementChild": JSType.ELEMENT,
    ".nextElementSibling": JSType.ELEMENT,
    ".previousElementSibling": JSType.ELEMENT,
    ".cloneNode(": JSType.ELEMENT,

    # === RegExp ===
    "new RegExp(": JSType.REGEXP,
    "RegExp(": JSType.REGEXP,

    # === Date ===
    "new Date(": JSType.DATE,

    # === Map/Set ===
    "new Map(": JSType.MAP,
    "new Set(": JSType.SET,
    "new WeakMap(": JSType.MAP,
    "new WeakSet(": JSType.SET,

    # === Promise ===
    "new Promise(": JSType.PROMISE,
    "Promise.resolve(": JSType.PROMISE,
    "Promise.reject(": JSType.PROMISE,
    "Promise.all(": JSType.PROMISE,
    "Promise.race(": JSType.PROMISE,
    ".then(": JSType.PROMISE,

    # === DB Collections ===
    "mongoose.model(": JSType.DB_COLLECTION,
    "db.collection(": JSType.DB_COLLECTION,
    ".createCollection(": JSType.DB_COLLECTION,
    "sequelize.define(": JSType.DB_COLLECTION,
    "Model.extend(": JSType.DB_COLLECTION,

    # === DB Clients ===
    "MongoClient(": JSType.DB_CLIENT,
    "new MongoClient(": JSType.DB_CLIENT,
    "mongoose.connect(": JSType.DB_CLIENT,
    "mongoose.createConnection(": JSType.DB_CLIENT,
    "new Sequelize(": JSType.DB_CLIENT,
    "knex(": JSType.DB_CLIENT,

    # === HTTP ===
    "new Request(": JSType.HTTP_REQUEST,
    "express(": JSType.OBJECT,
    "new Response(": JSType.HTTP_RESPONSE,

    # === JSON ===
    "JSON.parse(": JSType.OBJECT,
}

# Patterns that indicate a variable is a database collection
COLLECTION_INDICATORS = [
    "mongoose.model",
    "Schema(",
    "new Schema",
    "db.collection(",
    "MongoClient",
    ".createCollection(",
    "sequelize.define(",
    "Model.extend(",
    "model(",
]

# Methods that exist on Arrays but NOT on DB collections
ARRAY_ONLY_METHODS = {
    "map", "filter", "reduce", "reduceRight", "forEach",
    "every", "some", "flat", "flatMap", "fill",
    "copyWithin", "entries", "keys", "values",
    "at", "findLast", "findLastIndex", "toReversed",
    "toSorted", "toSpliced", "with",
}

# Methods shared between Array and DB Collection (ambiguous)
AMBIGUOUS_METHODS = {
    "find", "findOne", "findIndex", "includes",
    "sort", "reverse", "splice", "push", "pop",
    "shift", "unshift", "indexOf", "lastIndexOf",
    "slice", "concat",
}

# Methods that exist on DB collections but NOT on Arrays
DB_ONLY_METHODS = {
    "findOne", "findById", "findOneAndUpdate", "findOneAndDelete",
    "findOneAndReplace", "insertOne", "insertMany",
    "updateOne", "updateMany", "deleteOne", "deleteMany",
    "replaceOne", "aggregate", "countDocuments",
    "estimatedDocumentCount", "distinct", "watch",
    "bulkWrite", "createIndex", "dropIndex",
}


class TypeInferenceEngine:
    """
    Lightweight type inference for JavaScript variables.

    Tracks variable types based on assignment patterns to help
    disambiguate method names (e.g., Array.find vs MongoDB.find).
    """

    def __init__(self):
        self.variable_types: Dict[str, JSType] = {}

    def infer_from_assignment(self, var_name: str, rhs_text: str) -> JSType:
        """
        Infer type from the right-hand side of an assignment.

        Args:
            var_name: Variable being assigned
            rhs_text: Source text of the right-hand side expression

        Returns:
            Inferred JSType
        """
        if not rhs_text:
            return JSType.UNKNOWN

        rhs = rhs_text.strip()

        # Check literal patterns first (most reliable)
        if rhs.startswith("["):
            inferred = JSType.ARRAY
        elif rhs.startswith("{"):
            inferred = JSType.OBJECT
        elif rhs.startswith('"') or rhs.startswith("'") or rhs.startswith("`"):
            inferred = JSType.STRING
        elif rhs.replace(".", "", 1).replace("-", "", 1).isdigit():
            inferred = JSType.NUMBER
        elif rhs.startswith("0x") or rhs.startswith("0o") or rhs.startswith("0b"):
            inferred = JSType.NUMBER
        elif rhs in ("true", "false"):
            inferred = JSType.BOOLEAN
        elif rhs in ("null", "undefined"):
            inferred = JSType.UNKNOWN
        elif rhs.startswith("new Date"):
            inferred = JSType.DATE
        elif rhs.startswith("new RegExp") or (rhs.startswith("/") and "/" in rhs[1:]):
            inferred = JSType.REGEXP
        elif rhs.startswith("new Map") or rhs.startswith("new WeakMap"):
            inferred = JSType.MAP
        elif rhs.startswith("new Set") or rhs.startswith("new WeakSet"):
            inferred = JSType.SET
        else:
            # Check constructor/method patterns from RETURN_TYPE_DB
            inferred = JSType.UNKNOWN
            for pattern, js_type in RETURN_TYPE_DB.items():
                if pattern in rhs:
                    inferred = js_type
                    break

            # Check DB collection indicators
            if inferred == JSType.UNKNOWN:
                for indicator in COLLECTION_INDICATORS:
                    if indicator in rhs:
                        inferred = JSType.DB_COLLECTION
                        break

        if inferred != JSType.UNKNOWN:
            self.variable_types[var_name] = inferred
            logger.debug(f"Type inference: {var_name} = {inferred.value}")

        return inferred

    def get_type(self, var_name: str) -> JSType:
        """Get inferred type for a variable."""
        return self.variable_types.get(var_name, JSType.UNKNOWN)

    def set_type(self, var_name: str, js_type: JSType) -> None:
        """Explicitly set a variable's type."""
        self.variable_types[var_name] = js_type

    def is_array_method(self, receiver_type: JSType, method_name: str) -> bool:
        """
        Check if a method call is on an Array (not a DB collection).

        Returns True if receiver is known to be an Array AND method
        exists on Array.prototype.
        """
        if receiver_type != JSType.ARRAY:
            return False
        return method_name in ARRAY_ONLY_METHODS or method_name in AMBIGUOUS_METHODS

    def is_database_method(self, receiver_type: JSType, method_name: str) -> bool:
        """
        Check if a method call is on a DB collection.

        Returns True if receiver is known to be a DB collection AND method
        exists on collection prototype.
        """
        if receiver_type != JSType.DB_COLLECTION:
            return False
        return method_name in DB_ONLY_METHODS or method_name in AMBIGUOUS_METHODS

    def is_safe_method_call(self, var_name: str, method_name: str) -> bool:
        """
        Check if a method call on var_name is safe (not a vulnerability sink).

        This is the main disambiguation method used by detectors:
        - If var is Array and method is 'find' -> safe (Array.prototype.find)
        - If var is DB_COLLECTION and method is 'find' -> NOT safe (potential injection)
        - If var is UNKNOWN -> NOT safe (assume worst case)

        Returns:
            True if method call is provably safe (not a vulnerability)
        """
        var_type = self.get_type(var_name)

        if var_type == JSType.UNKNOWN:
            return False  # Unknown = assume dangerous

        # Array methods are safe (no injection risk)
        if var_type == JSType.ARRAY and method_name in (ARRAY_ONLY_METHODS | AMBIGUOUS_METHODS):
            return True

        # String methods are safe
        if var_type == JSType.STRING:
            return True

        # Number/Boolean methods are safe
        if var_type in (JSType.NUMBER, JSType.BOOLEAN):
            return True

        # DOM element methods are generally safe (except innerHTML assignment)
        if var_type == JSType.ELEMENT and method_name not in ("innerHTML", "outerHTML"):
            return True

        return False

    def reset(self) -> None:
        """Reset all inferred types."""
        self.variable_types.clear()
