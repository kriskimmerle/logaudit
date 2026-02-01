"""
Example file with proper logging practices.
This should pass LogAudit with no issues.
"""

import logging
import sys

# Proper logger setup
logger = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)


def authenticate_user(username, password_hash):
    """Good: Log username, not password; use hash reference"""
    logger.info("User login attempt: username=%s", username)
    logger.debug("Password hash verified: %s", password_hash[:8] + "...")


def process_user_data(user_id, metadata):
    """Good: Log IDs and non-sensitive metadata only"""
    logger.info("Processing user: user_id=%s, account_type=%s", 
                user_id, metadata.get('account_type'))
    logger.debug("User metadata keys: %s", list(metadata.keys()))


def debug_network(connection_id):
    """Good: Log connection ID, not raw IP"""
    logger.info("Connection established: connection_id=%s", connection_id)


def simple_function():
    """Good: Use logger instead of print"""
    logger.info("Processing started")
    logger.debug("Initialization complete")


def performance_optimized(user_id, action):
    """Good: Lazy formatting - evaluated only if logged"""
    logger.info("User %s performed %s", user_id, action)
    logger.debug("Action details: user=%s action=%s timestamp=%s", 
                 user_id, action, "2024-01-01")


def handle_errors():
    """Good: Proper error level in exception handler"""
    try:
        result = 1 / 0
    except ZeroDivisionError as e:
        logger.error("Division by zero: %s", e)
        # logger.exception() automatically includes traceback and exception info
        logger.exception("Full traceback for division error: %s", e)


def catch_exception():
    """Good: Include exception in log message"""
    try:
        dangerous_operation()
    except ValueError as e:
        logger.error("Operation failed: %s", e)
    
    # Debug logging outside exception handler is fine
    logger.debug("Exception handling complete")


def dangerous_operation():
    raise ValueError("Something went wrong")


def access_files():
    """Good: Log generic paths or sanitized paths"""
    logger.info("Reading configuration from config directory")
    logger.debug("Loaded %d configuration files", 5)
    logger.info("Configuration initialized successfully")


def log_user_action(user_id, action_type):
    """Good: Use parameterized logging"""
    logger.info("User action: user_id=%s action=%s", user_id, action_type)


def api_connection(connection_id):
    """Good: Log connection ID, not credentials"""
    logger.debug("API connection established: id=%s", connection_id)
    logger.info("Authentication successful")


class UserService:
    """Good: Proper logging in class methods"""
    
    def __init__(self):
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
    
    def process(self, item_count):
        self.logger.info("Processing %d items", item_count)
        self.logger.debug("Process started")
        
    def authenticate(self, user_id):
        """Good: Log user ID, not token"""
        self.logger.info("Authentication attempt: user_id=%s", user_id)
        self.logger.debug("Token validated successfully")


def main():
    """Good: Proper main function logging"""
    logger.info("Application starting")
    
    try:
        service = UserService()
        service.process(100)
        logger.info("Processing complete")
    except Exception as e:
        logger.exception("Application error: %s", e)
        sys.exit(1)
    
    logger.info("Application shutdown complete")


if __name__ == "__main__":
    main()
