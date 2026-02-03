#!/usr/bin/env python3
"""logaudit - Python Logging Best Practices Auditor.

Zero-dependency static analysis tool that audits Python code for logging
antipatterns, performance issues, and best practice violations.

Usage:
    logaudit path/to/file.py
    logaudit path/to/project/
    logaudit --check --min-score 80 .
    logaudit --json .
    cat file.py | logaudit -

Rules:
    LOG001  f-string in logging call (use lazy % formatting)
    LOG002  .format() in logging call (use lazy % formatting)
    LOG003  % formatting in logging call (pass args to logging function)
    LOG004  String concatenation in logging call
    LOG005  print() used instead of logging
    LOG006  Missing exc_info in exception handler logging
    LOG007  Exception swallowed without logging
    LOG008  logger.exception() used outside except block
    LOG009  Redundant exc_info=True with logger.exception()
    LOG010  Root logger used directly (logging.info vs logger.info)
    LOG011  Logger name doesn't match module name
    LOG012  Sensitive data patterns in log messages
    LOG013  Logging in comprehension or lambda
    LOG014  Bare logger.debug() with expensive computation
    LOG015  Missing logging import (uses print extensively)
    LOG016  Inconsistent logger variable names
    LOG017  Exception logged at wrong level (error vs warning)
    LOG018  Generic log message (no context)
    LOG019  Log message too long (readability)
    LOG020  Duplicate log messages in same function
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

# ── Severity levels ──────────────────────────────────────────────────────────

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

# ── Rule definitions ─────────────────────────────────────────────────────────

RULES: dict[str, dict[str, str]] = {
    "LOG001": {
        "name": "logging-fstring",
        "severity": SEVERITY_WARNING,
        "message": "f-string used in logging call; use lazy % formatting for deferred evaluation",
        "fix": "Replace logger.{method}(f\"...\") with logger.{method}(\"...%s...\", arg)",
    },
    "LOG002": {
        "name": "logging-format-string",
        "severity": SEVERITY_WARNING,
        "message": ".format() used in logging call; use lazy % formatting",
        "fix": "Replace logger.{method}(\"...\".format(...)) with logger.{method}(\"...%s...\", arg)",
    },
    "LOG003": {
        "name": "logging-percent-format",
        "severity": SEVERITY_INFO,
        "message": "% formatting used in logging call; pass args to logging function instead",
        "fix": "Replace logger.{method}(\"...%s...\" % arg) with logger.{method}(\"...%s...\", arg)",
    },
    "LOG004": {
        "name": "logging-string-concat",
        "severity": SEVERITY_WARNING,
        "message": "String concatenation in logging call; use lazy % formatting",
        "fix": "Replace logger.{method}(\"prefix\" + var) with logger.{method}(\"prefix %s\", var)",
    },
    "LOG005": {
        "name": "print-instead-of-logging",
        "severity": SEVERITY_INFO,
        "message": "print() used; consider using logging module for production code",
        "fix": "Replace print(...) with logger.info(...) or logger.debug(...)",
    },
    "LOG006": {
        "name": "missing-exc-info",
        "severity": SEVERITY_ERROR,
        "message": "Logging in exception handler without exc_info; traceback will be lost",
        "fix": "Add exc_info=True: logger.{method}(\"...\", exc_info=True) or use logger.exception()",
    },
    "LOG007": {
        "name": "exception-swallowed",
        "severity": SEVERITY_ERROR,
        "message": "Exception caught but not logged; failure will be invisible",
        "fix": "Add logging in the except block: logger.exception(\"...\") or logger.error(\"...\", exc_info=True)",
    },
    "LOG008": {
        "name": "exception-outside-handler",
        "severity": SEVERITY_WARNING,
        "message": "logger.exception() used outside except block; may produce misleading output",
        "fix": "Use logger.error() outside except blocks; logger.exception() auto-attaches exc_info",
    },
    "LOG009": {
        "name": "redundant-exc-info",
        "severity": SEVERITY_INFO,
        "message": "Redundant exc_info=True with logger.exception(); exception() already includes it",
        "fix": "Remove exc_info=True: logger.exception(\"...\") already captures exception info",
    },
    "LOG010": {
        "name": "root-logger",
        "severity": SEVERITY_WARNING,
        "message": "Root logger used directly; use module-level logger instead",
        "fix": "Create logger: logger = logging.getLogger(__name__) and use logger.{method}()",
    },
    "LOG011": {
        "name": "logger-name-mismatch",
        "severity": SEVERITY_INFO,
        "message": "Logger name doesn't match module; may cause confusion in log output",
        "fix": "Use logging.getLogger(__name__) for consistent logger naming",
    },
    "LOG012": {
        "name": "sensitive-data-logged",
        "severity": SEVERITY_ERROR,
        "message": "Potential sensitive data in log message",
        "fix": "Remove or mask sensitive data before logging; avoid logging passwords, tokens, keys, SSNs, etc.",
    },
    "LOG013": {
        "name": "logging-in-comprehension",
        "severity": SEVERITY_WARNING,
        "message": "Logging call inside comprehension or lambda; likely a mistake or performance issue",
        "fix": "Move logging outside the comprehension; use a regular loop if logging is needed per item",
    },
    "LOG014": {
        "name": "expensive-debug-log",
        "severity": SEVERITY_INFO,
        "message": "Potentially expensive computation in debug log without level guard",
        "fix": "Guard with: if logger.isEnabledFor(logging.DEBUG): logger.debug(...)",
    },
    "LOG015": {
        "name": "missing-logging-import",
        "severity": SEVERITY_INFO,
        "message": "File uses print() extensively but doesn't import logging; consider using logging module",
        "fix": "import logging; logger = logging.getLogger(__name__); replace print() calls",
    },
    "LOG016": {
        "name": "inconsistent-logger-names",
        "severity": SEVERITY_INFO,
        "message": "Multiple logger variable names used in same file",
        "fix": "Use a single, consistent logger variable name (conventionally 'logger' or 'log')",
    },
    "LOG017": {
        "name": "wrong-exception-level",
        "severity": SEVERITY_WARNING,
        "message": "Exception logged at debug/info level; should typically be warning/error",
        "fix": "Use logger.error() or logger.exception() for exceptions, not logger.debug()/logger.info()",
    },
    "LOG018": {
        "name": "generic-log-message",
        "severity": SEVERITY_INFO,
        "message": "Generic log message without context (e.g., 'error occurred', 'failed')",
        "fix": "Add specific context: logger.error(\"Failed to process order %s: %s\", order_id, reason)",
    },
    "LOG019": {
        "name": "log-message-too-long",
        "severity": SEVERITY_INFO,
        "message": "Log message exceeds 200 characters; consider splitting or reducing verbosity",
        "fix": "Shorten the message or use structured logging (extra={...}) for detailed context",
    },
    "LOG020": {
        "name": "duplicate-log-message",
        "severity": SEVERITY_INFO,
        "message": "Duplicate log message in same function",
        "fix": "Differentiate log messages to aid debugging; add context to distinguish call sites",
    },
}

# ── Logging methods and module references ────────────────────────────────────

LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "fatal", "exception", "log"}
LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "critical", "fatal"}
EXCEPTION_LOG_LEVELS = {"error", "critical", "fatal", "exception"}
LOW_LEVELS = {"debug", "info"}

# Sensitive data patterns in variable names and string content
SENSITIVE_PATTERNS = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api_key|apikey|api[-_]?secret|"
    r"auth[-_]?token|access[-_]?token|private[-_]?key|credential|"
    r"ssn|social[-_]?security|credit[-_]?card|card[-_]?number|cvv|"
    r"bank[-_]?account|routing[-_]?number)"
)

# Generic/useless log messages
GENERIC_MESSAGES = re.compile(
    r"^(error|failed|exception|something went wrong|an error occurred|"
    r"error occurred|failure|oops|problem|issue|bug|unexpected|unknown error|"
    r"caught exception|handling error|processing failed|operation failed)$",
    re.IGNORECASE,
)

# ── Finding dataclass ────────────────────────────────────────────────────────


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str
    line: int
    col: int = 0
    context: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }
        if self.col:
            d["col"] = self.col
        if self.context:
            d["context"] = self.context
        if self.fix:
            d["fix"] = self.fix
        return d


# ── AST Helpers ──────────────────────────────────────────────────────────────


def _is_logging_call(node: ast.Call) -> tuple[bool, str, str]:
    """Check if a Call node is a logging call. Returns (is_log, method, receiver)."""
    if isinstance(node.func, ast.Attribute):
        method = node.func.attr
        if method not in LOG_METHODS:
            return False, "", ""
        # logger.info(...) or logging.info(...)
        if isinstance(node.func.value, ast.Name):
            return True, method, node.func.value.id
        # self.logger.info(...)
        if isinstance(node.func.value, ast.Attribute):
            return True, method, node.func.value.attr
    return False, "", ""


def _is_fstring(node: ast.expr) -> bool:
    """Check if a node is an f-string (JoinedStr)."""
    return isinstance(node, ast.JoinedStr)


def _is_format_call(node: ast.expr) -> bool:
    """Check if a node is a .format() call on a string."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, (ast.Constant, ast.JoinedStr))
    )


def _is_percent_format(node: ast.expr) -> bool:
    """Check if a node is a % formatting operation on a string."""
    return (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mod)
        and isinstance(node.left, ast.Constant)
        and isinstance(node.left.value, str)
    )


def _is_string_concat(node: ast.expr) -> bool:
    """Check if a node is string concatenation (+ with at least one string)."""
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Add):
        return False
    return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) or \
           isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)


def _has_exc_info(node: ast.Call) -> bool:
    """Check if a call has exc_info=True keyword argument."""
    for kw in node.keywords:
        if kw.arg == "exc_info":
            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
            if isinstance(kw.value, ast.Name):  # exc_info=some_var
                return True
    return False


def _get_string_value(node: ast.expr) -> str | None:
    """Extract string value from a constant node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _get_first_arg_str(node: ast.Call) -> str | None:
    """Get the string value of the first argument to a call, if it's a constant string."""
    if node.args:
        return _get_string_value(node.args[0])
    return None


def _node_contains_call(node: ast.expr, func_names: set[str]) -> bool:
    """Check if an expression contains a function call to any of the named functions."""
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            if isinstance(child.func, ast.Name) and child.func.id in func_names:
                return True
            if isinstance(child.func, ast.Attribute) and child.func.attr in func_names:
                return True
    return False


def _contains_sensitive_name(node: ast.expr) -> str | None:
    """Check if an expression tree contains references to sensitive-looking variable names."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            m = SENSITIVE_PATTERNS.search(child.id)
            if m:
                return m.group(0)
        if isinstance(child, ast.Attribute):
            m = SENSITIVE_PATTERNS.search(child.attr)
            if m:
                return m.group(0)
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            m = SENSITIVE_PATTERNS.search(child.value)
            if m:
                return m.group(0)
    return None


# ── Main Auditor ─────────────────────────────────────────────────────────────


class LogAuditor(ast.NodeVisitor):
    def __init__(self, filename: str = "<stdin>", source: str = "", ignore_rules: set[str] | None = None,
                 severity_filter: str | None = None):
        self.filename = filename
        self.source = source
        self.source_lines = source.splitlines() if source else []
        self.findings: list[Finding] = []
        self.ignore_rules = ignore_rules or set()
        self.severity_filter = severity_filter

        # State tracking
        self._in_except = False
        self._except_has_logging = False
        self._except_node: ast.ExceptHandler | None = None
        self._in_comprehension = False
        self._in_lambda = False
        self._current_function: str | None = None
        self._function_log_messages: dict[str, list[tuple[str, int]]] = {}

        # Module-level info
        self._imports_logging = False
        self._logger_names: set[str] = set()
        self._logger_getlogger_names: dict[str, str | None] = {}  # var -> name arg
        self._print_count = 0
        self._log_call_count = 0
        self._root_logger_calls = 0

    def _add(self, rule: str, line: int, col: int = 0, context: str = "", **fmt_kwargs: str) -> None:
        if rule in self.ignore_rules:
            return
        rule_def = RULES[rule]
        severity = rule_def["severity"]
        if self.severity_filter:
            severity_order = {SEVERITY_ERROR: 3, SEVERITY_WARNING: 2, SEVERITY_INFO: 1}
            if severity_order.get(severity, 0) < severity_order.get(self.severity_filter, 0):
                return
        msg = rule_def["message"]
        fix = rule_def.get("fix", "")
        for k, v in fmt_kwargs.items():
            fix = fix.replace(f"{{{k}}}", v)
        self.findings.append(Finding(
            rule=rule, severity=severity, message=msg,
            file=self.filename, line=line, col=col,
            context=context, fix=fix,
        ))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "logging":
                self._imports_logging = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and (node.module == "logging" or node.module.startswith("logging.")):
            self._imports_logging = True
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track logger = logging.getLogger(...)
        if (len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "getLogger"):
            name = node.targets[0].id
            self._logger_names.add(name)
            # Check the argument to getLogger
            logger_name_arg: str | None = None
            if node.value.args:
                arg = node.value.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    logger_name_arg = arg.value
                elif isinstance(arg, ast.Name) and arg.id == "__name__":
                    logger_name_arg = "__name__"
            else:
                logger_name_arg = None  # root logger via getLogger()
            self._logger_getlogger_names[name] = logger_name_arg
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        old_func = self._current_function
        self._current_function = node.name
        self._function_log_messages[node.name] = []
        self.generic_visit(node)
        # Check for duplicate messages in this function (LOG020)
        msgs = self._function_log_messages.get(node.name, [])
        seen: dict[str, int] = {}
        for msg_text, line in msgs:
            if msg_text in seen:
                self._add("LOG020", line, context=f"Duplicate: \"{msg_text[:60]}\"")
            else:
                seen[msg_text] = line
        self._current_function = old_func

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        old_in_except = self._in_except
        old_has_logging = self._except_has_logging
        old_except_node = self._except_node
        self._in_except = True
        self._except_has_logging = False
        self._except_node = node
        self.generic_visit(node)

        # LOG007: Exception swallowed without logging
        if not self._except_has_logging:
            # Check if the except block has any content beyond pass/...
            has_content = False
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.Pass, ast.Expr)):
                    if isinstance(child, ast.Expr) and isinstance(child.value, ast.Constant):
                        continue  # docstring/ellipsis
                    if isinstance(child, ast.Pass):
                        continue
                has_content = True
                break
            # Also check: if it's a bare except: pass or except Exception: pass
            # That's definitely swallowing
            body_is_pass = (
                len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            )
            body_is_ellipsis = (
                len(node.body) == 1
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and node.body[0].value.value is ...
            )
            # Re-raise counts as not swallowing
            has_reraise = False
            for child in ast.walk(node):
                if isinstance(child, ast.Raise):
                    has_reraise = True
                    break

            if not has_reraise and (body_is_pass or body_is_ellipsis or not has_content):
                # Only flag if except catches something meaningful
                # Don't flag except: pass in trivial cleanup
                self._add("LOG007", node.lineno, context=self._get_source_line(node.lineno))

        self._in_except = old_in_except
        self._except_has_logging = old_has_logging
        self._except_node = old_except_node

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)

    def _visit_comprehension(self, node: ast.AST) -> None:
        old = self._in_comprehension
        self._in_comprehension = True
        self.generic_visit(node)
        self._in_comprehension = old

    def visit_Lambda(self, node: ast.Lambda) -> None:
        old = self._in_lambda
        self._in_lambda = True
        self.generic_visit(node)
        self._in_lambda = old

    def visit_Call(self, node: ast.Call) -> None:
        # Track print() calls
        if isinstance(node.func, ast.Name) and node.func.id == "print":
            self._print_count += 1
            # LOG005: print instead of logging (only flag if logging IS imported)
            if self._imports_logging:
                self._add("LOG005", node.lineno,
                          context=self._get_source_line(node.lineno))

        is_log, method, receiver = _is_logging_call(node)
        if is_log:
            self._log_call_count += 1
            if self._in_except:
                self._except_has_logging = True

            # LOG010: Root logger used directly
            if receiver == "logging":
                self._root_logger_calls += 1
                self._add("LOG010", node.lineno,
                          context=self._get_source_line(node.lineno),
                          method=method)

            # LOG013: Logging in comprehension or lambda
            if self._in_comprehension or self._in_lambda:
                self._add("LOG013", node.lineno,
                          context=self._get_source_line(node.lineno))

            # LOG008: logger.exception() outside except block
            if method == "exception" and not self._in_except:
                self._add("LOG008", node.lineno,
                          context=self._get_source_line(node.lineno))

            # LOG009: Redundant exc_info=True with logger.exception()
            if method == "exception" and _has_exc_info(node):
                self._add("LOG009", node.lineno,
                          context=self._get_source_line(node.lineno))

            # Check first argument for format antipatterns
            if node.args:
                first_arg = node.args[0]

                # LOG001: f-string
                if _is_fstring(first_arg):
                    self._add("LOG001", node.lineno,
                              context=self._get_source_line(node.lineno),
                              method=method)

                # LOG002: .format()
                elif _is_format_call(first_arg):
                    self._add("LOG002", node.lineno,
                              context=self._get_source_line(node.lineno),
                              method=method)

                # LOG003: % formatting
                elif _is_percent_format(first_arg):
                    self._add("LOG003", node.lineno,
                              context=self._get_source_line(node.lineno),
                              method=method)

                # LOG004: String concatenation
                elif _is_string_concat(first_arg):
                    self._add("LOG004", node.lineno,
                              context=self._get_source_line(node.lineno),
                              method=method)

                # LOG018: Generic/useless log message
                msg_str = _get_string_value(first_arg)
                if msg_str is not None:
                    stripped = msg_str.strip()
                    if GENERIC_MESSAGES.match(stripped):
                        self._add("LOG018", node.lineno,
                                  context=f"\"{stripped}\"")

                    # LOG019: Message too long
                    if len(stripped) > 200:
                        self._add("LOG019", node.lineno,
                                  context=f"Message length: {len(stripped)} chars")

                    # Track for LOG020 (duplicate messages in same function)
                    if self._current_function and stripped:
                        self._function_log_messages.setdefault(self._current_function, []).append(
                            (stripped, node.lineno)
                        )

            # LOG006: Missing exc_info in except handler
            if self._in_except and method in LOG_LEVELS and method not in EXCEPTION_LOG_LEVELS:
                # Logging at debug/info/warning level in except block without exc_info
                if not _has_exc_info(node):
                    # Only flag error-like scenarios
                    pass  # We handle this more carefully below

            if self._in_except and method in LOG_LEVELS:
                # LOG017: Exception logged at debug/info level
                if method in LOW_LEVELS and not _has_exc_info(node):
                    self._add("LOG017", node.lineno,
                              context=self._get_source_line(node.lineno))

                # LOG006: Any logging in except without exc_info (non-exception methods)
                if method not in {"exception"} and not _has_exc_info(node):
                    # Only flag for error/critical/fatal — those typically need the traceback
                    if method in {"error", "critical", "fatal"}:
                        self._add("LOG006", node.lineno,
                                  context=self._get_source_line(node.lineno),
                                  method=method)

            # LOG012: Sensitive data in log arguments
            for arg in node.args:
                sensitive = _contains_sensitive_name(arg)
                if sensitive:
                    self._add("LOG012", node.lineno,
                              context=f"Sensitive variable: '{sensitive}'")
                    break
            else:
                for kw in node.keywords:
                    if kw.arg in {"exc_info", "stack_info", "stacklevel", "extra"}:
                        continue
                    sensitive = _contains_sensitive_name(kw.value)
                    if sensitive:
                        self._add("LOG012", node.lineno,
                                  context=f"Sensitive variable: '{sensitive}'")
                        break

            # LOG014: Expensive computation in debug log
            if method == "debug" and node.args:
                for arg in node.args:
                    if _node_contains_call(arg, {"json", "dumps", "repr", "str", "pformat",
                                                  "format", "serialize", "to_dict", "to_json",
                                                  "prettify", "pprint"}):
                        self._add("LOG014", node.lineno,
                                  context=self._get_source_line(node.lineno))
                        break

        self.generic_visit(node)

    def _get_source_line(self, lineno: int) -> str:
        if 0 < lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def finalize(self) -> None:
        """Run post-traversal checks."""
        # LOG015: Many print() calls, no logging import
        if not self._imports_logging and self._print_count >= 5:
            self._add("LOG015", 1,
                      context=f"{self._print_count} print() calls, no logging import")

        # LOG016: Inconsistent logger variable names
        if len(self._logger_names) > 1:
            names_str = ", ".join(sorted(self._logger_names))
            self._add("LOG016", 1,
                      context=f"Logger variables: {names_str}")

        # LOG011: Logger name doesn't match module
        module_name = Path(self.filename).stem
        for var, name_arg in self._logger_getlogger_names.items():
            if name_arg is None:
                continue  # getLogger() with no args = root logger, flagged by LOG010 logic if used
            if name_arg == "__name__":
                continue  # Best practice
            # Check if the string name roughly matches the module
            if name_arg != module_name and not name_arg.endswith(f".{module_name}"):
                self._add("LOG011", 1,
                          context=f"Logger '{var}' uses name '{name_arg}', "
                                  f"expected '__name__' or '{module_name}'")


# ── File scanning ────────────────────────────────────────────────────────────


def audit_source(source: str, filename: str = "<stdin>",
                 ignore_rules: set[str] | None = None,
                 severity_filter: str | None = None) -> list[Finding]:
    """Audit a Python source string."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []

    auditor = LogAuditor(filename=filename, source=source,
                         ignore_rules=ignore_rules,
                         severity_filter=severity_filter)
    auditor.visit(tree)
    auditor.finalize()
    return auditor.findings


def audit_file(filepath: str, ignore_rules: set[str] | None = None,
               severity_filter: str | None = None) -> list[Finding]:
    """Audit a Python file."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except (OSError, IOError):
        return []
    return audit_source(source, filename=filepath,
                        ignore_rules=ignore_rules,
                        severity_filter=severity_filter)


def find_python_files(path: str) -> list[str]:
    """Recursively find Python files."""
    result: list[str] = []
    path_obj = Path(path)
    if path_obj.is_file():
        if path_obj.suffix == ".py":
            result.append(str(path_obj))
    elif path_obj.is_dir():
        for root, dirs, files in os.walk(path_obj):
            # Skip hidden and common non-source dirs
            dirs[:] = [d for d in dirs if not d.startswith(".")
                       and d not in {"__pycache__", "node_modules", ".git", ".tox",
                                     ".eggs", "venv", ".venv", "env", ".env",
                                     ".mypy_cache", ".pytest_cache", "dist", "build"}]
            for f in sorted(files):
                if f.endswith(".py"):
                    result.append(os.path.join(root, f))
    return result


# ── Scoring and grading ──────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {
    SEVERITY_ERROR: 10,
    SEVERITY_WARNING: 5,
    SEVERITY_INFO: 2,
}


def compute_score(findings: list[Finding]) -> int:
    """Compute a 0-100 score. 100 = no findings, 0 = many findings."""
    if not findings:
        return 100
    total_weight = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    # Diminishing returns curve
    score = max(0, 100 - total_weight)
    return score


def grade_from_score(score: int) -> str:
    if score >= 98:
        return "A+"
    elif score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"


# ── Output formatting ────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    SEVERITY_ERROR: "\033[91m",
    SEVERITY_WARNING: "\033[93m",
    SEVERITY_INFO: "\033[96m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

GRADE_COLORS = {
    "A+": "\033[92m", "A": "\033[92m",
    "B": "\033[93m", "C": "\033[93m",
    "D": "\033[91m", "F": "\033[91m",
}


def format_findings(findings: list[Finding], use_color: bool = True) -> str:
    """Format findings as human-readable text."""
    if not findings:
        return ""
    lines: list[str] = []
    for f in findings:
        if use_color:
            color = SEVERITY_COLORS.get(f.severity, "")
            lines.append(
                f"  {color}{f.severity.upper():>7}{RESET}  "
                f"{BOLD}{f.rule}{RESET}  "
                f"{f.file}:{f.line}  "
                f"{f.message}"
            )
        else:
            lines.append(
                f"  {f.severity.upper():>7}  {f.rule}  "
                f"{f.file}:{f.line}  {f.message}"
            )
        if f.context:
            if use_color:
                lines.append(f"           {DIM}{f.context}{RESET}")
            else:
                lines.append(f"           {f.context}")
    return "\n".join(lines)


def format_summary(all_findings: list[Finding], files_count: int,
                   use_color: bool = True, verbose: bool = False) -> str:
    """Format a summary with grade and score."""
    score = compute_score(all_findings)
    grade = grade_from_score(score)

    error_count = sum(1 for f in all_findings if f.severity == SEVERITY_ERROR)
    warn_count = sum(1 for f in all_findings if f.severity == SEVERITY_WARNING)
    info_count = sum(1 for f in all_findings if f.severity == SEVERITY_INFO)

    lines: list[str] = []
    if use_color:
        gc = GRADE_COLORS.get(grade, "")
        lines.append(f"\n{BOLD}{'─' * 60}{RESET}")
        lines.append(
            f"  {BOLD}Grade: {gc}{grade}{RESET}  "
            f"{BOLD}Score: {gc}{score}/100{RESET}  "
            f"{DIM}({files_count} files scanned){RESET}"
        )
        parts = []
        if error_count:
            parts.append(f"\033[91m{error_count} errors{RESET}")
        if warn_count:
            parts.append(f"\033[93m{warn_count} warnings{RESET}")
        if info_count:
            parts.append(f"\033[96m{info_count} info{RESET}")
        if parts:
            lines.append(f"  {', '.join(parts)}")
        else:
            lines.append(f"  \033[92mNo issues found ✓{RESET}")
        lines.append(f"{BOLD}{'─' * 60}{RESET}")
    else:
        lines.append(f"\n{'─' * 60}")
        lines.append(f"  Grade: {grade}  Score: {score}/100  ({files_count} files scanned)")
        parts = []
        if error_count:
            parts.append(f"{error_count} errors")
        if warn_count:
            parts.append(f"{warn_count} warnings")
        if info_count:
            parts.append(f"{info_count} info")
        if parts:
            lines.append(f"  {', '.join(parts)}")
        else:
            lines.append("  No issues found ✓")
        lines.append(f"{'─' * 60}")

    # Verbose: show fix suggestions
    if verbose and all_findings:
        lines.append("")
        lines.append(f"  {BOLD}Fix suggestions:{RESET}" if use_color else "  Fix suggestions:")
        seen_rules: set[str] = set()
        for f in all_findings:
            if f.rule not in seen_rules and f.fix:
                seen_rules.add(f.rule)
                if use_color:
                    lines.append(f"  {BOLD}{f.rule}{RESET}: {f.fix}")
                else:
                    lines.append(f"  {f.rule}: {f.fix}")

    return "\n".join(lines)


def format_json(all_findings: list[Finding], files_count: int) -> str:
    """Format output as JSON."""
    score = compute_score(all_findings)
    grade = grade_from_score(score)
    return json.dumps({
        "grade": grade,
        "score": score,
        "files_scanned": files_count,
        "total_findings": len(all_findings),
        "errors": sum(1 for f in all_findings if f.severity == SEVERITY_ERROR),
        "warnings": sum(1 for f in all_findings if f.severity == SEVERITY_WARNING),
        "info": sum(1 for f in all_findings if f.severity == SEVERITY_INFO),
        "findings": [f.to_dict() for f in all_findings],
    }, indent=2)


# ── CLI ──────────────────────────────────────────────────────────────────────


def print_help() -> None:
    print(f"""logaudit v{__version__} — Python Logging Best Practices Auditor

Usage:
    logaudit [options] <path> [<path> ...]
    cat file.py | logaudit -

Options:
    -h, --help              Show this help
    -v, --version           Show version
    --check                 Exit with code 1 if score below threshold (CI mode)
    --min-score N           Minimum score for --check (default: 80)
    --json                  Output as JSON
    --severity LEVEL        Minimum severity: error, warning, info (default: all)
    --ignore RULES          Comma-separated rules to ignore (e.g., LOG001,LOG005)
    --verbose               Show fix suggestions
    --no-color              Disable colored output
    --list-rules            List all rules and exit

Examples:
    logaudit myproject/
    logaudit --check --min-score 90 src/
    logaudit --json --severity warning .
    logaudit --ignore LOG005,LOG015 .
    cat app.py | logaudit -
""")


def print_rules() -> None:
    print(f"logaudit v{__version__} — Rules\n")
    for rule_id, rule_def in sorted(RULES.items()):
        sev = rule_def["severity"].upper()
        name = rule_def["name"]
        msg = rule_def["message"]
        print(f"  {rule_id}  [{sev:>7}]  {name}")
        print(f"           {msg}")
        print()


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]

    # Parse args
    paths: list[str] = []
    check_mode = False
    min_score = 80
    json_mode = False
    severity_filter: str | None = None
    ignore_rules: set[str] = set()
    verbose = False
    no_color = False

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-h", "--help"):
            print_help()
            return 0
        elif arg in ("-v", "--version"):
            print(f"logaudit {__version__}")
            return 0
        elif arg == "--list-rules":
            print_rules()
            return 0
        elif arg == "--check":
            check_mode = True
        elif arg == "--min-score":
            i += 1
            if i < len(args):
                try:
                    min_score = int(args[i])
                except ValueError:
                    print(f"Error: --min-score requires an integer, got '{args[i]}'", file=sys.stderr)
                    return 2
        elif arg == "--json":
            json_mode = True
        elif arg == "--severity":
            i += 1
            if i < len(args):
                severity_filter = args[i].lower()
                if severity_filter not in (SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_INFO):
                    print(f"Error: --severity must be error, warning, or info", file=sys.stderr)
                    return 2
        elif arg == "--ignore":
            i += 1
            if i < len(args):
                ignore_rules = {r.strip().upper() for r in args[i].split(",")}
        elif arg == "--verbose":
            verbose = True
        elif arg == "--no-color":
            no_color = True
        elif not arg.startswith("-"):
            paths.append(arg)
        elif arg == "-":
            paths.append("-")
        else:
            print(f"Unknown option: {arg}", file=sys.stderr)
            return 2
        i += 1

    if not paths:
        print_help()
        return 0

    use_color = not no_color and not json_mode and sys.stdout.isatty()

    all_findings: list[Finding] = []
    files_count = 0

    for path in paths:
        if path == "-":
            source = sys.stdin.read()
            findings = audit_source(source, filename="<stdin>",
                                    ignore_rules=ignore_rules,
                                    severity_filter=severity_filter)
            all_findings.extend(findings)
            files_count += 1
        else:
            py_files = find_python_files(path)
            for fp in py_files:
                findings = audit_file(fp, ignore_rules=ignore_rules,
                                      severity_filter=severity_filter)
                all_findings.extend(findings)
                files_count += 1

    # Sort findings by file, then line
    all_findings.sort(key=lambda f: (f.file, f.line))

    if json_mode:
        print(format_json(all_findings, files_count))
    else:
        if all_findings:
            print(format_findings(all_findings, use_color=use_color))
        print(format_summary(all_findings, files_count,
                             use_color=use_color, verbose=verbose))

    if check_mode:
        score = compute_score(all_findings)
        if score < min_score:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
