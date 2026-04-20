"""
log_parser.py
-------------
Parses Apache/Nginx combined log format into structured records.
"""

import re
from datetime import datetime
from typing import Optional

# Combined Log Format regex:
# 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+'          # IP address
    r'\S+\s+'                   # ident (ignored)
    r'\S+\s+'                   # user (ignored)
    r'\[(?P<timestamp>[^\]]+)\]\s+'  # timestamp
    r'"(?P<method>\S+)\s+'      # HTTP method
    r'(?P<path>\S+)\s+'         # request path
    r'\S+"\s+'                  # HTTP version
    r'(?P<status>\d{3})\s+'     # status code
    r'(?P<size>\S+)'            # response size
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'  # optional referer + UA
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_log_line(line: str) -> Optional[dict]:
    """
    Parse a single Apache/Nginx log line.
    Returns a dict or None if line doesn't match.
    """
    line = line.strip()
    if not line:
        return None

    match = LOG_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()

    # Parse timestamp to ISO format
    try:
        ts = datetime.strptime(data["timestamp"], TIMESTAMP_FORMAT)
        data["timestamp"] = ts.isoformat()
        data["hour"] = ts.hour
        data["day_of_week"] = ts.weekday()
    except ValueError:
        data["hour"] = -1
        data["day_of_week"] = -1

    # Cast numeric fields
    data["status"] = int(data["status"])
    try:
        data["size"] = int(data["size"])
    except (ValueError, TypeError):
        data["size"] = 0

    # Clean optional fields
    data["referer"] = data.get("referer") or ""
    data["user_agent"] = data.get("user_agent") or ""

    return data


def parse_log_text(text: str) -> list[dict]:
    """
    Parse multiple log lines from a string blob.
    Returns list of parsed log dicts (skips unparseable lines).
    """
    results = []
    for line in text.splitlines():
        parsed = parse_log_line(line)
        if parsed:
            results.append(parsed)
    return results
