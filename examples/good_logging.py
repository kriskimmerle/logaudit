"""Example file with proper logging practices."""
import logging

logger = logging.getLogger(__name__)


def process_order(order_id: str, items: list) -> bool:
    """Process an order with proper logging."""
    logger.info("Processing order %s with %d items", order_id, len(items))

    try:
        validate_order(order_id, items)
    except ValueError:
        logger.exception("Order validation failed for %s", order_id)
        return False
    except ConnectionError:
        logger.error("Database connection failed while processing order %s",
                      order_id, exc_info=True)
        return False

    for item in items:
        logger.debug("Processing item %s in order %s", item.id, order_id)

    logger.info("Order %s processed successfully", order_id)
    return True


def validate_order(order_id: str, items: list) -> None:
    """Validate order data."""
    if not items:
        logger.warning("Order %s has no items", order_id)
        raise ValueError(f"Empty order: {order_id}")

    logger.debug("Order %s validated with %d items", order_id, len(items))


def cleanup_old_orders(days: int) -> int:
    """Clean up old orders."""
    logger.info("Starting cleanup of orders older than %d days", days)

    try:
        count = delete_old_orders(days)
    except Exception:
        logger.exception("Failed to clean up old orders (threshold: %d days)", days)
        raise

    logger.info("Cleaned up %d old orders", count)
    return count


# Placeholder functions
def delete_old_orders(days):
    return 0
