"""Example file with many logging antipatterns for testing logaudit."""
import logging

# LOG011: Logger name doesn't match module
logger = logging.getLogger("wrong_module_name")
log = logging.getLogger("also_wrong")  # LOG016: inconsistent names

def process_user(user_id, password):
    """Process a user request."""
    # LOG001: f-string in logging
    logger.info(f"Processing user {user_id}")

    # LOG002: .format() in logging
    logger.debug("User {} is being processed".format(user_id))

    # LOG003: % formatting
    logger.warning("User %s has issue" % user_id)

    # LOG004: String concatenation
    logger.error("Failed for user: " + str(user_id))

    # LOG012: Sensitive data logged
    logger.info("Authenticating with password: %s", password)

    # LOG010: Root logger used directly
    logging.info("This uses the root logger")

    # LOG018: Generic message
    logger.error("error occurred")

    # LOG019: Long message
    logger.info("This is a very long log message that goes on and on and on and keeps going and going and going and doesn't stop and just keeps adding more and more words until it becomes unreasonably long and hard to read in any log viewer or terminal output window that exists today or tomorrow")

    # LOG014: Expensive debug
    logger.debug("Full data: %s", json.dumps({"key": "value"}, indent=2))

    try:
        result = do_something()
    except ValueError:
        # LOG006: Missing exc_info in error logging
        logger.error("Something failed")
    except TypeError:
        # LOG007: Exception swallowed
        pass
    except RuntimeError as e:
        # LOG017: Exception at wrong level
        logger.debug("Got an error: %s", e)
    except Exception as e:
        # This is fine - uses exception()
        logger.exception("Unexpected error")

    # LOG008: exception() outside except
    logger.exception("This is not in an except block")

    # LOG009: Redundant exc_info
    try:
        risky()
    except Exception:
        logger.exception("Error", exc_info=True)

    # LOG020: Duplicate messages
    logger.info("Starting process")
    logger.info("Starting process")

    # LOG013: Logging in comprehension
    results = [logger.debug("Item: %s", x) or x for x in range(10)]


def another_function():
    """Another function with issues."""
    # LOG005: print instead of logging (logging is imported)
    print("Debug output here")
    print("More debug")
    print("Even more")
