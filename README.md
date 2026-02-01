# logaudit

**A zero-dependency Python log hygiene scanner**

logaudit is a static analysis tool that scans Python source code for logging anti-patterns. It helps prevent secrets leaks, PII exposure, performance issues, and security vulnerabilities in your logging code.

## Features

- 🔍 **AST-based analysis** — Accurate detection using Python's built-in `ast` module
- 🚫 **Zero dependencies** — Uses only Python standard library
- 🛡️ **Security-focused** — Detects secrets, PII, and injection vulnerabilities
- ⚡ **Performance tips** — Identifies inefficient logging patterns
- 📊 **Multiple output formats** — Human-readable text or JSON for CI/CD
- 🎯 **Configurable** — Ignore specific rules or set severity thresholds

## Installation

### From source
```bash
git clone https://github.com/kriskimmerle/logaudit.git
cd logaudit
chmod +x logaudit.py
```

### Direct download
```bash
curl -o logaudit.py https://raw.githubusercontent.com/kriskimmerle/logaudit/main/logaudit.py
chmod +x logaudit.py
```

## Usage

### Basic usage
```bash
# Scan current directory
python3 logaudit.py

# Scan specific files
python3 logaudit.py myapp.py utils.py

# Scan directory recursively
python3 logaudit.py -r src/

# CI mode (exit 1 if issues found)
python3 logaudit.py --check src/
```

### Options

```
logaudit [OPTIONS] PATH [PATH...]

Options:
  --format text|json         Output format (default: text)
  --severity info|warning|error   Minimum severity to show (default: info)
  --ignore RULE_ID          Ignore specific rules (repeatable)
  --check                   Exit 1 if any issues found (CI mode)
  --list-rules              Show all available rules
  -q, --quiet               Only show errors (suppress details)
  -r, --recursive           Scan directories recursively
  -h, --help                Show help message
```

### Examples

```bash
# Show only errors and warnings
python3 logaudit.py --severity warning myapp.py

# Ignore specific rules
python3 logaudit.py --ignore LA003 --ignore LA006 src/

# JSON output for CI integration
python3 logaudit.py --format json --check src/ > audit.json

# List all rules
python3 logaudit.py --list-rules
```

## Rules

### LA001: Secrets in log calls [ERROR]
Detects potential secrets in logging calls.

**Triggers on:**
- `password=`, `passwd=`, `pwd=`
- `secret=`, `secret_key=`
- `token=`, `access_token=`, `auth_token=`
- `api_key=`, `apikey=`
- `credential=`, `credentials=`
- `private_key=`, `priv_key=`

**Bad:**
```python
logger.info(f"Login: password={password}")
logger.debug(f"API key: api_key={key}")
```

**Good:**
```python
logger.info("Login attempt: user=%s", username)
logger.debug("API authentication successful")
```

---

### LA002: PII in log calls [ERROR]
Detects potential Personally Identifiable Information in log strings.

**Triggers on:**
- Email addresses
- Phone numbers (various formats)
- Social Security Numbers
- IP addresses

**Bad:**
```python
logger.info(f"User email: {email}")
logger.debug(f"Phone: {phone}, SSN: {ssn}")
```

**Good:**
```python
logger.info("User registered: user_id=%s", user_id)
logger.debug("Contact info updated for user %s", user_id)
```

---

### LA003: print() instead of logger [WARNING]
Flags `print()` calls that should use proper logging.

**Bad:**
```python
def process_data():
    print("Processing started")
    print(f"Error: {error}")
```

**Good:**
```python
def process_data():
    logger.info("Processing started")
    logger.error("Error: %s", error)
```

---

### LA004: f-string in log calls [WARNING]
Flags f-strings in logging calls. Use lazy formatting for better performance.

**Bad:**
```python
logger.info(f"User {user_id} performed {action}")
logger.debug(f"Result: {result}")
```

**Good:**
```python
logger.info("User %s performed %s", user_id, action)
logger.debug("Result: %s", result)
```

**Why?** Lazy formatting only evaluates arguments if the log level is enabled.

---

### LA005: Wrong log level in exception handler [WARNING]
Flags `info` or `debug` logging in exception handlers.

**Bad:**
```python
try:
    risky_operation()
except Exception:
    logger.info("An error occurred")  # Too low level!
```

**Good:**
```python
try:
    risky_operation()
except Exception as e:
    logger.error("Operation failed: %s", e)
    # or
    logger.exception("Operation failed")
```

---

### LA006: Bare exception logging [INFO]
Flags exception logging without including the exception variable.

**Bad:**
```python
try:
    operation()
except ValueError as e:
    logger.error("An error occurred")  # Exception details lost!
```

**Good:**
```python
try:
    operation()
except ValueError as e:
    logger.error("Operation failed: %s", e)
    # or
    logger.exception("Operation failed")
```

---

### LA007: Hardcoded sensitive filenames in logs [WARNING]
Flags logging of sensitive file paths.

**Triggers on:**
- `/etc/shadow`, `/etc/passwd`
- `~/.ssh/*`, `~/.aws/credentials`
- `.pem`, `.key` files
- `id_rsa`, `id_dsa`

**Bad:**
```python
logger.info("Reading /etc/shadow")
logger.debug(f"SSH key: ~/.ssh/id_rsa")
```

**Good:**
```python
logger.info("Reading system configuration")
logger.debug("SSH key loaded successfully")
```

---

### LA008: Log format string injection [ERROR]
Flags potential format string injection vulnerabilities.

**Bad:**
```python
def log_message(user_input):
    logger.info(user_input)  # Injection risk!
    logger.info("Message: {}".format(user_input))
    logger.info("Message: %s" % user_input)
```

**Good:**
```python
def log_message(user_input):
    logger.info("User message: %s", user_input)
```

---

## CI/CD Integration

### GitHub Actions
```yaml
- name: Run logaudit
  run: |
    curl -o logaudit.py https://raw.githubusercontent.com/kriskimmerle/logaudit/main/logaudit.py
    python3 logaudit.py --check --format json src/ > logaudit-report.json
```

### GitLab CI
```yaml
logaudit:
  script:
    - python3 logaudit.py --check --severity warning src/
```

### Pre-commit hook
```bash
#!/bin/bash
# .git/hooks/pre-commit
python3 logaudit.py --check --severity error $(git diff --cached --name-only --diff-filter=ACM | grep '\.py$')
```

## Development

### Run tests
```bash
# Test against bad example (should find issues)
python3 logaudit.py examples/bad_logging.py

# Test against good example (should be clean)
python3 logaudit.py examples/good_logging.py
```

### Project structure
```
logaudit/
├── logaudit.py         # Main tool (single file, zero dependencies)
├── README.md           # This file
├── LICENSE             # MIT License
├── pyproject.toml      # Package metadata
└── examples/
    ├── good_logging.py # Clean code examples
    └── bad_logging.py  # Anti-pattern examples
```

## Why logaudit?

**Security:** Accidentally logging secrets or PII is a common mistake that can lead to data breaches.

**Performance:** f-strings in log calls are evaluated even when logging is disabled. Lazy formatting is more efficient.

**Best practices:** Enforcing consistent logging patterns makes debugging easier and logs more useful.

**Zero dependencies:** Works everywhere Python 3.7+ runs. No installation headaches.

## Contributing

Contributions welcome! Ideas for new rules:
- Logging in loops without rate limiting
- Missing contextual information (request IDs, user IDs)
- Overly verbose debug logs
- Structured logging violations

## License

MIT License - see LICENSE file for details.

## Author

Built by [@kriskimmerle](https://github.com/kriskimmerle)
