"""Safe diagnostic operations; no access to files, shell or workers."""
from datetime import datetime, timezone

VERSION = "0.1.0"

def server_status() -> dict:
    return {"status": "ok", "service": "cg-mcp-test", "version": VERSION,
            "mode": "diagnostic", "utc": datetime.now(timezone.utc).isoformat()}

def echo_message(message: str) -> str:
    if not isinstance(message, str) or len(message) > 512:
        raise ValueError("message must be a string of at most 512 characters")
    return message

def add_numbers(a: int, b: int) -> int:
    if type(a) is not int or type(b) is not int or max(abs(a), abs(b)) > 1_000_000:
        raise ValueError("a and b must be integers between -1000000 and 1000000")
    return a + b
