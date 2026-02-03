# logaudit

**Python Logging Best Practices Auditor** — Zero-dependency static analysis tool that audits Python code for logging antipatterns, performance issues, and best practice violations.

Like `pylint` for logging, but dedicated and comprehensive. Every Python project uses logging; logaudit makes sure it's done right.

## Why?

Existing tools have a few logging rules scattered among hundreds of others:
- **pylint**: 3 rules (W1201, W1202, W1203) — just format style
- **Ruff**: 1 rule (G004) — just f-strings
- **flake8-logging**: ~5 rules — needs flake8 + install

**logaudit** provides **20 dedicated rules** covering format performance, exception handling, security, and best practices — all in a single zero-dependency file.

## Installation

```bash
# Just download it (zero dependencies, Python 3.9+)
curl -O https://raw.githubusercontent.com/kriskimmerle/logaudit/main/logaudit.py
chmod +x logaudit.py

# Or clone
git clone https://github.com/kriskimmerle/logaudit.git
cd logaudit
python logaudit.py --help
```

## Quick Start

```bash
# Audit a file
python logaudit.py myapp.py

# Audit a project
python logaudit.py src/

# CI mode (exit 1 if score < 80)
python logaudit.py --check --min-score 80 .

# JSON output
python logaudit.py --json .

# Only show errors
python logaudit.py --severity error .

# Ignore specific rules
python logaudit.py --ignore LOG005,LOG015 .

# Pipe from stdin
cat app.py | python logaudit.py -
```

## Rules (20)

### Errors (security & correctness)

| Rule | Name | Description |
|------|------|-------------|
| LOG006 | missing-exc-info | Logging in exception handler without `exc_info`; traceback will be lost |
| LOG007 | exception-swallowed | Exception caught but not logged; failure will be invisible |
| LOG012 | sensitive-data-logged | Potential sensitive data (passwords, tokens, keys) in log message |

### Warnings (performance & antipatterns)

| Rule | Name | Description |
|------|------|-------------|
| LOG001 | logging-fstring | f-string in logging call; use lazy `%` formatting for deferred evaluation |
| LOG002 | logging-format-string | `.format()` in logging call; use lazy `%` formatting |
| LOG004 | logging-string-concat | String concatenation in logging call |
| LOG005 | print-instead-of-logging | `print()` used when logging module is imported |
| LOG008 | exception-outside-handler | `logger.exception()` used outside except block |
| LOG010 | root-logger | Root logger used directly (`logging.info` vs `logger.info`) |
| LOG013 | logging-in-comprehension | Logging call inside comprehension or lambda |
| LOG017 | wrong-exception-level | Exception logged at debug/info level instead of error |

### Info (style & improvements)

| Rule | Name | Description |
|------|------|-------------|
| LOG003 | logging-percent-format | `%` formatting used in logging call; pass args to function instead |
| LOG009 | redundant-exc-info | Redundant `exc_info=True` with `logger.exception()` |
| LOG011 | logger-name-mismatch | Logger name doesn't match module name |
| LOG014 | expensive-debug-log | Expensive computation in debug log without level guard |
| LOG015 | missing-logging-import | File uses `print()` extensively but doesn't import logging |
| LOG016 | inconsistent-logger-names | Multiple logger variable names in same file |
| LOG018 | generic-log-message | Generic log message without context ("error occurred") |
| LOG019 | log-message-too-long | Log message exceeds 200 characters |
| LOG020 | duplicate-log-message | Duplicate log message in same function |

## Example Output

```
$ python logaudit.py examples/bad_logging.py --verbose

  WARNING  LOG001  bad_logging.py:11  f-string used in logging call
           logger.info(f"Processing user {user_id}")
    ERROR  LOG012  bad_logging.py:23  Potential sensitive data in log message
           Sensitive variable: 'password'
    ERROR  LOG006  bad_logging.py:41  Logging in exception handler without exc_info
           logger.error("Something failed")
    ERROR  LOG007  bad_logging.py:42  Exception caught but not logged
           except TypeError:
  WARNING  LOG017  bad_logging.py:47  Exception logged at debug/info level
           logger.debug("Got an error: %s", e)

────────────────────────────────────────────────────────────
  Grade: F  Score: 7/100  (1 files scanned)
  3 errors, 7 warnings, 14 info
────────────────────────────────────────────────────────────

  Fix suggestions:
  LOG001: Replace logger.info(f"...") with logger.info("...%s...", arg)
  LOG012: Remove or mask sensitive data before logging
  LOG006: Add exc_info=True or use logger.exception()
  ...
```

## CI/CD Integration

### GitHub Actions

```yaml
- name: Audit logging
  run: python logaudit.py --check --min-score 80 src/
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: logaudit
      name: logaudit
      entry: python logaudit.py --check
      language: python
      types: [python]
```

## Options

```
-h, --help              Show help
-v, --version           Show version
--check                 Exit 1 if score below threshold (CI mode)
--min-score N           Minimum score for --check (default: 80)
--json                  Output as JSON
--severity LEVEL        Minimum severity: error, warning, info
--ignore RULES          Comma-separated rules to ignore
--verbose               Show fix suggestions
--no-color              Disable colored output
--list-rules            List all rules
```

## JSON Output

```json
{
  "grade": "F",
  "score": 7,
  "files_scanned": 1,
  "total_findings": 24,
  "errors": 3,
  "warnings": 7,
  "info": 14,
  "findings": [
    {
      "rule": "LOG001",
      "severity": "warning",
      "message": "f-string used in logging call...",
      "file": "bad_logging.py",
      "line": 11,
      "context": "logger.info(f\"Processing user {user_id}\")"
    }
  ]
}
```

## Why These Rules Matter

### Performance (LOG001-LOG004)
f-strings and `.format()` are evaluated **immediately**, even if the log level is disabled. With lazy `%` formatting, the string is only formatted when the message is actually logged:
```python
# BAD: string always formatted, even at WARNING level
logger.debug(f"Processing {len(expensive_list)} items")

# GOOD: string only formatted if DEBUG is enabled
logger.debug("Processing %d items", len(expensive_list))
```

### Security (LOG012)
Sensitive data in logs is a compliance nightmare (GDPR, PCI-DSS, HIPAA):
```python
# BAD: password ends up in log files
logger.info("Login attempt: user=%s, password=%s", user, password)

# GOOD: never log credentials
logger.info("Login attempt: user=%s", user)
```

### Correctness (LOG006-LOG007)
Lost tracebacks make debugging impossible:
```python
# BAD: traceback is lost
except Exception as e:
    logger.error("Failed: %s", e)

# GOOD: traceback preserved
except Exception as e:
    logger.exception("Failed")  # or logger.error("...", exc_info=True)
```

## Requirements

- Python 3.9+
- Zero dependencies (uses only `ast`, `json`, `os`, `re`, `sys` from stdlib)

## License

MIT
