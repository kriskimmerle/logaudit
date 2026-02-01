"""
Example file with logging anti-patterns.
This should trigger all LogAudit rules.
"""

import logging

logger = logging.getLogger(__name__)


def authenticate_user(username, password):
    """LA001: Secrets in log calls"""
    logger.info(f"User login attempt: username={username}, password={password}")
    # Should never log passwords!


def process_user_data(email, phone, ssn):
    """LA002: PII in log calls"""
    logger.info(f"Processing user: email={email}, phone={phone}")
    logger.debug(f"User SSN: {ssn}")
    # Should never log PII directly!


def debug_network(ip_address):
    """LA002: IP addresses in logs"""
    logger.info(f"Connection from IP: {ip_address}")


def simple_function():
    """LA003: print() instead of logger"""
    print("This should use logging")
    print("Processing started...")
    # Use logger instead of print!


def performance_issue(user_id, action):
    """LA004: f-string in log calls"""
    logger.info(f"User {user_id} performed {action}")
    # Should use: logger.info("User %s performed %s", user_id, action)


def handle_errors():
    """LA005: Wrong log level in exception handler"""
    try:
        result = 1 / 0
    except ZeroDivisionError:
        logger.info("Division by zero occurred")  # Should use error/warning!


def catch_exception():
    """LA006: Bare exception logging"""
    try:
        dangerous_operation()
    except ValueError as e:
        logger.error("An error occurred")  # Should include exception: logger.error("Error: %s", e)


def dangerous_operation():
    raise ValueError("Something went wrong")


def access_sensitive_files():
    """LA007: Hardcoded sensitive filenames"""
    logger.info("Reading credentials from ~/.aws/credentials")
    logger.debug("Checking /etc/shadow for user")
    logger.info("Loading SSH key from ~/.ssh/id_rsa")


def log_user_input(user_message):
    """LA008: Log format string injection"""
    logger.info(user_message)  # Variable as format string - injection risk!


def another_injection_risk(msg):
    """LA008: Using .format() in logs"""
    logger.info("User said: {}".format(msg))  # Should use lazy formatting


def api_key_leak(api_key, secret_key):
    """LA001: More secrets"""
    logger.debug(f"Connecting with api_key={api_key}")
    logger.info(f"Auth token: secret_key={secret_key}")


class UserService:
    """LA003: print in class methods"""
    
    def process(self):
        print("Processing in class method")  # Should use logger
        
    def authenticate(self, token):
        """LA001: Token in logs"""
        logger.info(f"Auth attempt with token={token}")


if __name__ == "__main__":
    # Multiple issues in one file
    print("Starting application")  # LA003
    authenticate_user("admin", "supersecret")  # LA001
    process_user_data("user@example.com", "555-123-4567", "123-45-6789")  # LA002
