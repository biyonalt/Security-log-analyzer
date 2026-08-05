"""
Parser module for Python Log Analyzer.
Responsible for reading log files and converting log lines into structured LogEntry objects
using regular expressions. Supports Apache access logs, Linux auth logs, and generic fallbacks.
"""

import re
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List, Tuple

# Initialize module logger
logger = logging.getLogger(__name__)

@dataclass
class LogEntry:
    """Dataclass representing a single structured log entry."""
    timestamp: datetime
    level: str  # INFO, WARNING, ERROR, CRITICAL
    ip: Optional[str]
    message: str
    is_login_attempt: bool
    is_login_success: bool
    raw_line: str


class LogParser:
    """Parses log files line-by-line using regular expressions."""

    # Regex pattern for IPv4 addresses
    IP_PATTERN = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

    # Apache Combined Log Format: IP - - [Timestamp] "Request" Status Size ...
    APACHE_PATTERN = re.compile(
        r"^(\S+) \S+ \S+ \[(.*?)\] \"(.*?)\" (\d{3}) (\d+|-)(?: \".*?\" \".*?\")?$"
    )

    # Syslog / Linux Auth Log Format: Month Day HH:MM:SS Hostname Process[PID]: Message
    AUTH_PATTERN = re.compile(
        r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) (\S+) (\S+?)(?:\[(\d+)\])?: (.*)$"
    )

    def __init__(self, filepath: str):
        """
        Initializes the parser.
        
        Args:
            filepath (str): Path to the log file to parse.
        """
        self.filepath = filepath

    def parse_timestamp(self, ts_str: str) -> datetime:
        """
        Attempts to parse a timestamp string into a datetime object.
        Supports Apache log timestamps, Syslog, ISO 8601, and custom logs.
        
        Args:
            ts_str (str): The raw timestamp string.
            
        Returns:
            datetime: The parsed datetime object, or datetime.now() as a fallback.
        """
        # Normalize whitespace
        ts_str = re.sub(r"\s+", " ", ts_str).strip()
        
        # Format configurations. Tuple format: (pattern, requires_year_patch)
        formats: List[Tuple[str, bool]] = [
            ("%d/%b/%Y:%H:%M:%S %z", False),    # Apache (e.g. 05/Aug/2026:08:00:01 +0000)
            ("%b %d %H:%M:%S", True),            # Syslog (e.g. Aug 5 08:01:10)
            ("%Y-%m-%d %H:%M:%S,%f", False),    # Python logging (e.g. 2026-08-05 10:11:12,345)
            ("%Y-%m-%d %H:%M:%S.%f", False),    # Python logging with dot (e.g. 2026-08-05 10:11:12.345)
            ("%Y-%m-%d %H:%M:%S", False),       # Standard ISO (e.g. 2026-08-05 10:11:12)
            ("%Y-%m-%dT%H:%M:%S%z", False),     # ISO 8601 (e.g. 2026-08-05T10:11:12+0000)
            ("%Y-%m-%dT%H:%M:%S.%f%z", False),  # ISO 8601 with ms (e.g. 2026-08-05T10:11:12.345+0000)
        ]
        
        for fmt, requires_year in formats:
            try:
                dt = datetime.strptime(ts_str, fmt)
                if requires_year:
                    # Syslog has no year, so patch it with the current year
                    dt = dt.replace(year=datetime.now().year)
                return dt
            except ValueError:
                continue
                
        # If all parsers fail, log warning and use current time
        logger.debug(f"Unable to parse timestamp '{ts_str}', defaulting to current time.")
        return datetime.now()

    def parse_line(self, line: str) -> Optional[LogEntry]:
        """
        Parses a single log line. Try Apache, then Linux Auth, and fall back to Generic.
        
        Args:
            line (str): Raw line from log file.
            
        Returns:
            Optional[LogEntry]: Parsed LogEntry object, or None if completely unparseable.
        """
        line_clean = line.strip()
        if not line_clean:
            return None

        # 1. Try Apache Pattern
        apache_match = self.APACHE_PATTERN.match(line_clean)
        if apache_match:
            return self._parse_apache(apache_match, line_clean)

        # 2. Try Linux Auth Pattern
        auth_match = self.AUTH_PATTERN.match(line_clean)
        if auth_match:
            return self._parse_auth(auth_match, line_clean)

        # 3. Fallback: Parse Generic Line
        return self._parse_generic(line_clean)

    def _parse_apache(self, match: re.Match, raw_line: str) -> LogEntry:
        """Helper to parse matched Apache log lines."""
        ip = match.group(1)
        ts_str = match.group(2)
        request_line = match.group(3)
        status_str = match.group(4)
        
        timestamp = self.parse_timestamp(ts_str)
        status_code = int(status_str)
        
        # Map levels based on HTTP status codes
        if status_code >= 500:
            level = "ERROR"
        elif status_code >= 400:
            level = "WARNING"
        else:
            level = "INFO"
            
        # Detect login attempt in Apache log
        is_login = False
        is_success = False
        
        # Look for POST requests to login endpoints
        request_upper = request_line.upper()
        if "POST" in request_upper and ("LOGIN" in request_upper or "SIGNIN" in request_upper or "AUTH" in request_upper):
            is_login = True
            # Status code 2xx or 3xx represents a successful login response/redirect
            if 200 <= status_code < 400:
                is_success = True
                
        return LogEntry(
            timestamp=timestamp,
            level=level,
            ip=ip,
            message=request_line,
            is_login_attempt=is_login,
            is_login_success=is_success,
            raw_line=raw_line
        )

    def _parse_auth(self, match: re.Match, raw_line: str) -> LogEntry:
        """Helper to parse matched Linux auth.log lines."""
        ts_str = match.group(1)
        # host = match.group(2)
        process = match.group(3)
        message = match.group(5)
        
        timestamp = self.parse_timestamp(ts_str)
        
        # Extract IP address from message if present
        ip_match = self.IP_PATTERN.search(message)
        ip = ip_match.group(0) if ip_match else None
        
        # Parse login behavior
        is_login = False
        is_success = False
        level = "INFO"
        
        message_lower = message.lower()
        
        # Successful logins
        if "accepted password" in message_lower or "accepted publickey" in message_lower or "session opened" in message_lower:
            # Avoid counting non-user system sessions as logins if they are just cron jobs
            if "sshd" in process.lower() or "login" in process.lower() or "pam_unix(sshd:session)" in message_lower:
                is_login = True
                is_success = True
                level = "INFO"
        # Failed logins
        elif "failed password" in message_lower or "invalid user" in message_lower or "authentication failure" in message_lower:
            is_login = True
            is_success = False
            level = "WARNING"
            
        # Refine levels based on keywords
        if not is_login:
            if "error" in message_lower or "failed" in message_lower:
                level = "ERROR"
            elif "critical" in message_lower or "fatal" in message_lower or "panic" in message_lower:
                level = "CRITICAL"
            elif "warning" in message_lower or "warn" in message_lower:
                level = "WARNING"
            else:
                level = "INFO"
                
        return LogEntry(
            timestamp=timestamp,
            level=level,
            ip=ip,
            message=f"{process}: {message}",
            is_login_attempt=is_login,
            is_login_success=is_success,
            raw_line=raw_line
        )

    def _parse_generic(self, raw_line: str) -> LogEntry:
        """Fallback parser for generic unstructured logs."""
        # Try to find IP address
        ip_match = self.IP_PATTERN.search(raw_line)
        ip = ip_match.group(0) if ip_match else None
        
        # Try to find Log Level
        raw_line_upper = raw_line.upper()
        if "CRITICAL" in raw_line_upper or "FATAL" in raw_line_upper or "PANIC" in raw_line_upper:
            level = "CRITICAL"
        elif "ERROR" in raw_line_upper or "ERR" in raw_line_upper:
            level = "ERROR"
        elif "WARNING" in raw_line_upper or "WARN" in raw_line_upper:
            level = "WARNING"
        else:
            level = "INFO"
            
        # Check login attempts
        is_login = False
        is_success = False
        raw_line_lower = raw_line.lower()
        if "login" in raw_line_lower or "login failure" in raw_line_lower or "failed login" in raw_line_lower or "failed password" in raw_line_lower:
            is_login = True
            if "success" in raw_line_lower or "accepted" in raw_line_lower or "opened" in raw_line_lower:
                is_success = True
                
        # Try to extract a timestamp by looking at the beginning of the line
        # Grabs first 19 chars (standard ISO datetime length) or similar
        timestamp = datetime.now()
        words = raw_line.split()
        if len(words) >= 3:
            # Test first 3 words (e.g. "Aug 5 08:01:10")
            candidate_ts = " ".join(words[:3])
            # Strip any trailing characters that look like process names or brackets
            candidate_ts_clean = re.sub(r"\[\d+\].*$", "", candidate_ts).strip()
            parsed = self.parse_timestamp(candidate_ts_clean)
            if parsed != timestamp:
                timestamp = parsed
            else:
                # Test first word (e.g. "2026-08-05T10:11:12")
                parsed = self.parse_timestamp(words[0])
                if parsed != timestamp:
                    timestamp = parsed
                    
        return LogEntry(
            timestamp=timestamp,
            level=level,
            ip=ip,
            message=raw_line,
            is_login_attempt=is_login,
            is_login_success=is_success,
            raw_line=raw_line
        )

    def parse_all(self) -> List[LogEntry]:
        """
        Parses the entire log file line-by-line efficiently.
        
        Returns:
            List[LogEntry]: List of parsed LogEntry objects.
        """
        entries: List[LogEntry] = []
        try:
            with open(self.filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    entry = self.parse_line(line)
                    if entry:
                        entries.append(entry)
        except Exception as e:
            logger.error(f"Error reading or parsing file {self.filepath}: {e}")
            raise
            
        return entries
