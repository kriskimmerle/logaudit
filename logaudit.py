#!/usr/bin/env python3
"""
logaudit - Python Log Hygiene Scanner

A zero-dependency AST-based linter for detecting logging anti-patterns in Python code.
"""

import ast
import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Dict, Any, Set
from dataclasses import dataclass, asdict


@dataclass
class Issue:
    """Represents a single log hygiene issue."""
    rule_id: str
    severity: str
    title: str
    description: str
    file: str
    line: int
    column: int
    code: str


@dataclass
class Rule:
    """Metadata for a linting rule."""
    id: str
    severity: str
    title: str
    description: str


# Rule definitions
RULES = [
    Rule("LA001", "ERROR", "Secrets in log calls",
         "Detects potential secrets (password, token, api_key, etc.) in logging calls"),
    Rule("LA002", "ERROR", "PII in log calls",
         "Detects potential PII (email, phone, SSN, IP addresses) in log strings"),
    Rule("LA003", "WARNING", "print() instead of logger",
         "Flags print() calls that should use proper logging"),
    Rule("LA004", "WARNING", "f-string in log calls",
         "Flags f-strings in log calls; use lazy formatting for performance"),
    Rule("LA005", "WARNING", "Wrong log level in exception handler",
         "Flags info/debug logging in exception handlers (should be error/warning)"),
    Rule("LA006", "INFO", "Bare exception logging",
         "Flags exception logging without including the exception variable"),
    Rule("LA007", "WARNING", "Hardcoded sensitive filenames in logs",
         "Flags logging of sensitive file paths (e.g., /etc/shadow, ~/.ssh/*)"),
    Rule("LA008", "ERROR", "Log format string injection",
         "Flags potential format string injection vulnerabilities"),
]

# Patterns for detection
SECRET_PATTERNS = [
    r'\b(password|passwd|pwd)\s*=',
    r'\b(secret|secret_key)\s*=',
    r'\b(token|access_token|auth_token)\s*=',
    r'\b(api_key|apikey)\s*=',
    r'\b(credential|credentials)\s*=',
    r'\bauth\s*=',
    r'\b(private_key|priv_key)\s*=',
]

PII_PATTERNS = [
    (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', 'email'),
    (r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', 'phone number'),
    (r'\b\d{3}-\d{2}-\d{4}\b', 'SSN'),
    (r'\b(?:\d{1,3}\.){3}\d{1,3}\b', 'IP address'),
]

SENSITIVE_PATHS = [
    r'/etc/shadow',
    r'/etc/passwd',
    r'\.ssh/',
    r'\.aws/credentials',
    r'\.env',
    r'credential',
    r'\.pem\b',
    r'\.key\b',
    r'id_rsa',
    r'id_dsa',
]


class LogAuditor(ast.NodeVisitor):
    """AST visitor that detects logging anti-patterns."""
    
    def __init__(self, filename: str, source: str, ignored_rules: Set[str]):
        self.filename = filename
        self.source_lines = source.splitlines()
        self.ignored_rules = ignored_rules
        self.issues: List[Issue] = []
        self.in_exception_handler = False
        
    def _get_source_line(self, lineno: int) -> str:
        """Get the source code line for a given line number."""
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""
    
    def _add_issue(self, rule_id: str, severity: str, title: str, 
                   description: str, node: ast.AST):
        """Add an issue if the rule is not ignored."""
        if rule_id not in self.ignored_rules:
            self.issues.append(Issue(
                rule_id=rule_id,
                severity=severity,
                title=title,
                description=description,
                file=self.filename,
                line=node.lineno,
                column=node.col_offset,
                code=self._get_source_line(node.lineno)
            ))
    
    def _is_logging_call(self, node: ast.Call) -> bool:
        """Check if a call is a logging function."""
        if isinstance(node.func, ast.Attribute):
            # logger.info(), logging.error(), etc.
            attr = node.func.attr
            return attr in ('debug', 'info', 'warning', 'warn', 'error', 
                          'critical', 'exception', 'log')
        return False
    
    def _is_print_call(self, node: ast.Call) -> bool:
        """Check if a call is print()."""
        return isinstance(node.func, ast.Name) and node.func.id == 'print'
    
    def _get_string_value(self, node: ast.AST) -> str:
        """Extract string value from AST node."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        elif isinstance(node, ast.JoinedStr):  # f-string
            # Reconstruct f-string as much as possible
            parts = []
            for value in node.values:
                if isinstance(value, ast.Constant):
                    parts.append(str(value.value))
                else:
                    parts.append("{...}")
            return "".join(parts)
        return ""
    
    def _check_secrets(self, text: str, node: ast.AST):
        """LA001: Check for secrets in log strings."""
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                self._add_issue(
                    "LA001", "ERROR", "Secrets in log calls",
                    f"Potential secret detected in log string: {pattern}",
                    node
                )
                return
    
    def _check_pii(self, text: str, node: ast.AST):
        """LA002: Check for PII in log strings."""
        for pattern, pii_type in PII_PATTERNS:
            if re.search(pattern, text):
                self._add_issue(
                    "LA002", "ERROR", "PII in log calls",
                    f"Potential {pii_type} detected in log string",
                    node
                )
                # Only report first PII match to avoid noise
                return
    
    def _check_sensitive_paths(self, text: str, node: ast.AST):
        """LA007: Check for sensitive file paths."""
        for pattern in SENSITIVE_PATHS:
            if re.search(pattern, text, re.IGNORECASE):
                self._add_issue(
                    "LA007", "WARNING", "Hardcoded sensitive filenames in logs",
                    f"Sensitive file path pattern detected: {pattern}",
                    node
                )
                return
    
    def _has_fstring(self, node: ast.AST) -> bool:
        """Check if node contains an f-string."""
        return isinstance(node, ast.JoinedStr)
    
    def _check_format_injection(self, node: ast.Call):
        """LA008: Check for potential format string injection."""
        if not self._is_logging_call(node):
            return
        
        # Check if first argument could be user-controlled
        if node.args:
            first_arg = node.args[0]
            # If it's a variable (not a literal), it might be user input
            if isinstance(first_arg, ast.Name):
                self._add_issue(
                    "LA008", "ERROR", "Log format string injection",
                    "Variable used as format string; use logger.info('%s', var) instead",
                    node
                )
            # Check for .format() or % formatting on variables
            elif isinstance(first_arg, ast.Call):
                if (isinstance(first_arg.func, ast.Attribute) and 
                    first_arg.func.attr == 'format'):
                    self._add_issue(
                        "LA008", "ERROR", "Log format string injection",
                        "Use lazy formatting: logger.info('msg %s', var) instead of 'msg {}'.format(var)",
                        node
                    )
            elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Mod):
                self._add_issue(
                    "LA008", "ERROR", "Log format string injection",
                    "Use lazy formatting: logger.info('msg %s', var) instead of 'msg' % var",
                    node
                )
    
    def visit_Call(self, node: ast.Call):
        """Visit function calls to check logging patterns."""
        # LA003: print() instead of logger
        if self._is_print_call(node) and "LA003" not in self.ignored_rules:
            self._add_issue(
                "LA003", "WARNING", "print() instead of logger",
                "Use logging instead of print() for production code",
                node
            )
        
        # Process logging calls
        if self._is_logging_call(node):
            # Check all string arguments
            for arg in node.args:
                text = self._get_string_value(arg)
                if text:
                    self._check_secrets(text, node)
                    self._check_pii(text, node)
                    self._check_sensitive_paths(text, node)
                
                # LA004: f-string in log calls
                if self._has_fstring(arg):
                    self._add_issue(
                        "LA004", "WARNING", "f-string in log calls",
                        "Use lazy formatting logger.info('msg %s', var) instead of f-strings for performance",
                        node
                    )
            
            # LA005: Wrong log level in exception handler
            if self.in_exception_handler:
                if isinstance(node.func, ast.Attribute):
                    level = node.func.attr
                    if level in ('info', 'debug'):
                        self._add_issue(
                            "LA005", "WARNING", "Wrong log level in exception handler",
                            f"Using logger.{level}() in exception handler; consider error/warning/exception",
                            node
                        )
            
            # LA008: Format string injection
            self._check_format_injection(node)
        
        self.generic_visit(node)
    
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        """Visit exception handlers to check logging in except blocks."""
        old_state = self.in_exception_handler
        self.in_exception_handler = True
        
        # LA006: Check for bare exception logging
        exception_var = node.name
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and self._is_logging_call(child):
                if isinstance(child.func, ast.Attribute):
                    level = child.func.attr
                    if level in ('exception', 'error') and exception_var:
                        # Check if exception variable is used in the call
                        has_exc_var = False
                        for arg in ast.walk(child):
                            if isinstance(arg, ast.Name) and arg.id == exception_var:
                                has_exc_var = True
                                break
                        
                        if not has_exc_var and "LA006" not in self.ignored_rules:
                            self._add_issue(
                                "LA006", "INFO", "Bare exception logging",
                                f"Exception variable '{exception_var}' not included in log call",
                                child
                            )
        
        self.generic_visit(node)
        self.in_exception_handler = old_state


def scan_file(filepath: Path, ignored_rules: Set[str]) -> List[Issue]:
    """Scan a single Python file for logging issues."""
    try:
        source = filepath.read_text(encoding='utf-8')
    except Exception as e:
        print(f"Error reading {filepath}: {e}", file=sys.stderr)
        return []
    
    try:
        tree = ast.parse(source, filename=str(filepath))
    except SyntaxError as e:
        print(f"Syntax error in {filepath}:{e.lineno}: {e.msg}", file=sys.stderr)
        return []
    
    auditor = LogAuditor(str(filepath), source, ignored_rules)
    auditor.visit(tree)
    return auditor.issues


def scan_path(path: Path, recursive: bool, ignored_rules: Set[str]) -> List[Issue]:
    """Scan a file or directory for logging issues."""
    all_issues = []
    
    if path.is_file():
        if path.suffix == '.py':
            all_issues.extend(scan_file(path, ignored_rules))
    elif path.is_dir():
        pattern = '**/*.py' if recursive else '*.py'
        for pyfile in path.glob(pattern):
            if pyfile.is_file():
                all_issues.extend(scan_file(pyfile, ignored_rules))
    
    return all_issues


def filter_by_severity(issues: List[Issue], min_severity: str) -> List[Issue]:
    """Filter issues by minimum severity level."""
    severity_order = {'INFO': 0, 'WARNING': 1, 'ERROR': 2}
    min_level = severity_order.get(min_severity.upper(), 0)
    
    return [
        issue for issue in issues
        if severity_order.get(issue.severity, 0) >= min_level
    ]


def format_text(issues: List[Issue], quiet: bool) -> str:
    """Format issues as human-readable text."""
    if not issues:
        return "✓ No issues found" if not quiet else ""
    
    lines = []
    for issue in sorted(issues, key=lambda x: (x.file, x.line)):
        lines.append(
            f"{issue.file}:{issue.line}:{issue.column}: "
            f"{issue.severity}: {issue.rule_id}: {issue.title}"
        )
        if not quiet:
            lines.append(f"  {issue.description}")
            lines.append(f"  {issue.code}")
            lines.append("")
    
    summary = f"\nFound {len(issues)} issue(s)"
    lines.append(summary)
    
    return "\n".join(lines)


def format_json(issues: List[Issue]) -> str:
    """Format issues as JSON."""
    return json.dumps([asdict(issue) for issue in issues], indent=2)


def list_rules():
    """Print all available rules."""
    print("LogAudit Rules:\n")
    for rule in RULES:
        print(f"{rule.id} [{rule.severity}]: {rule.title}")
        print(f"  {rule.description}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Python Log Hygiene Scanner - Detect logging anti-patterns",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        'paths', nargs='*', default=['.'],
        help='Files or directories to scan (default: current directory)'
    )
    parser.add_argument(
        '--format', choices=['text', 'json'], default='text',
        help='Output format (default: text)'
    )
    parser.add_argument(
        '--severity', choices=['info', 'warning', 'error'], 
        default='info',
        help='Minimum severity to show (default: info)'
    )
    parser.add_argument(
        '--ignore', action='append', dest='ignored_rules', default=[],
        help='Rule IDs to ignore (can be specified multiple times)'
    )
    parser.add_argument(
        '--check', action='store_true',
        help='Exit with code 1 if any issues found (CI mode)'
    )
    parser.add_argument(
        '--list-rules', action='store_true',
        help='Show all available rules and exit'
    )
    parser.add_argument(
        '-q', '--quiet', action='store_true',
        help='Only show errors (suppress descriptions and code snippets)'
    )
    parser.add_argument(
        '-r', '--recursive', action='store_true',
        help='Scan directories recursively'
    )
    
    args = parser.parse_args()
    
    if args.list_rules:
        list_rules()
        return 0
    
    # Collect all issues
    ignored_rules = set(args.ignored_rules)
    all_issues = []
    
    for path_str in args.paths:
        path = Path(path_str)
        if not path.exists():
            print(f"Error: Path not found: {path}", file=sys.stderr)
            return 1
        
        all_issues.extend(scan_path(path, args.recursive, ignored_rules))
    
    # Filter by severity
    filtered_issues = filter_by_severity(all_issues, args.severity)
    
    # Format output
    if args.format == 'json':
        print(format_json(filtered_issues))
    else:
        output = format_text(filtered_issues, args.quiet)
        if output:
            print(output)
    
    # Exit with appropriate code
    if args.check and filtered_issues:
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
