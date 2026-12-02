"""Diccionarios y firmas reutilizables para detección y ética en SQL Injection."""

from typing import Dict, FrozenSet, Tuple

# Palabras reservadas destructivas o modificadoras bloqueadas por los Guardrails Éticos
FORBIDDEN_SQL_KEYWORDS: FrozenSet[str] = frozenset(
    {
        "DROP",
        "DELETE",
        "TRUNCATE",
        "UPDATE",
        "INSERT",
        "ALTER",
        "CREATE",
        "REPLACE",
        "EXEC",
        "EXECUTE",
        "SHUTDOWN",
        "GRANT",
        "REVOKE",
        "MERGE",
        "INTO OUTFILE",
        "INTO DUMPFILE",
    }
)

# Firmas de errores SQL nativos por motor SGBD (compilables como regex case-insensitive)
SQL_ERROR_PATTERNS: Dict[str, Tuple[str, ...]] = {
    "PostgreSQL": (
        r"pg_query\(\)",
        r"pg_exec\(\)",
        r"ERROR:\s+syntax error at or near",
        r"unterminated quoted string at or near",
        r"invalid input syntax for (?:type )?(?:integer|uuid|numeric)",
        r"org\.postgresql\.util\.PSQLException",
    ),
    "MySQL": (
        r"you have an error in your sql syntax",
        r"warning:\s*mysql_",
        r"mysqli?_fetch_",
        r"sqlstate\[42000\]",
        r"com\.mysql\.jdbc\.exceptions",
        r"check the manual that corresponds to your (?:mysql|mariadb) server version",
    ),
    "SQLite": (
        r"sqlite3\.OperationalError",
        r"sqlite/jdbcdriver",
        r"unrecognized token:",
        r'near ".*?": syntax error',
        r"sql logic error",
    ),
    "MSSQL": (
        r"unclosed quotation mark after the character string",
        r"microsoft ole db provider for sql server",
        r"incorrect syntax near",
        r"system\.data\.sqlclient\.sqlexception",
    ),
    "Oracle": (
        r"ora-01756",
        r"ora-00933",
        r"ora-00907",
        r"quoted string not properly terminated",
    ),
}

# Sondas mínimas no destructivas de ruptura de sintaxis según tipo de dato
SQLI_ERROR_PROBES_STRING: Tuple[str, ...] = ("'", '"', "')", "';")
SQLI_ERROR_PROBES_NUMERIC: Tuple[str, ...] = ("1'", "1/0", "1 AND abc")
