"""
Engine module for Python Log Analyzer.
Acts as the central controller to orchestrate parsing, run filters (level, IP, date, search keyword),
and compute statistics including rates, login success metrics, and IP frequencies.
"""

import logging
from collections import Counter
from datetime import datetime
from typing import List, Dict, Any, Optional

from parser import LogParser, LogEntry
from detector import SecurityDetector

# Initialize module logger
logger = logging.getLogger(__name__)

class LogEngine:
    """Orchestrates parsing, filters log data, and compiles statistics."""

    def __init__(self, filepath: str):
        """
        Initializes the LogEngine.
        
        Args:
            filepath (str): Path to the log file to analyze.
        """
        self.filepath = filepath
        self.parser = LogParser(filepath)
        self.raw_entries: List[LogEntry] = []
        self.filtered_entries: List[LogEntry] = []

    def load_logs(self) -> int:
        """
        Reads and parses the log file.
        
        Returns:
            int: Number of entries successfully loaded.
        """
        logger.info(f"Loading and parsing log file: {self.filepath}")
        self.raw_entries = self.parser.parse_all()
        self.filtered_entries = list(self.raw_entries)  # Default: no filters
        logger.info(f"Successfully parsed {len(self.raw_entries)} entries.")
        return len(self.raw_entries)

    def apply_filters(
        self,
        level: Optional[str] = None,
        ip: Optional[str] = None,
        date_str: Optional[str] = None,
        keyword: Optional[str] = None
    ) -> int:
        """
        Filters the log entries in-place based on the provided criteria.
        
        Args:
            level (Optional[str]): Log level to filter by (e.g., 'ERROR').
            ip (Optional[str]): IP address to filter by.
            date_str (Optional[str]): Date string in 'YYYY-MM-DD' format.
            keyword (Optional[str]): Case-insensitive keyword search string.
            
        Returns:
            int: Number of entries after filters are applied.
        """
        filtered = self.raw_entries

        # 1. Filter by level
        if level:
            level_upper = level.upper()
            filtered = [e for e in filtered if e.level == level_upper]
            logger.info(f"Filter applied: level={level_upper} (Remaining: {len(filtered)})")

        # 2. Filter by IP
        if ip:
            filtered = [e for e in filtered if e.ip == ip]
            logger.info(f"Filter applied: ip={ip} (Remaining: {len(filtered)})")

        # 3. Filter by Date
        if date_str:
            try:
                target_date = datetime.strptime(date_str.strip(), "%Y-%m-%d").date()
                filtered = [e for e in filtered if e.timestamp.date() == target_date]
                logger.info(f"Filter applied: date={target_date} (Remaining: {len(filtered)})")
            except ValueError:
                logger.error(f"Invalid date format '{date_str}'. Expected YYYY-MM-DD. Date filter ignored.")

        # 4. Filter by Keyword (case-insensitive)
        if keyword:
            keyword_lower = keyword.lower()
            filtered = [
                e for e in filtered 
                if keyword_lower in e.message.lower() or keyword_lower in e.raw_line.lower()
            ]
            logger.info(f"Filter applied: keyword='{keyword}' (Remaining: {len(filtered)})")

        self.filtered_entries = filtered
        return len(self.filtered_entries)

    def generate_statistics(self) -> Dict[str, Any]:
        """
        Compiles analytical metrics and statistics from the current set of filtered entries.
        
        Returns:
            Dict[str, Any]: A dictionary containing total counts, rates, top IPs, and security metrics.
        """
        total = len(self.filtered_entries)
        
        # Level counts & percentages
        levels = ["INFO", "WARNING", "ERROR", "CRITICAL"]
        level_counts = {lvl: 0 for lvl in levels}
        for entry in self.filtered_entries:
            if entry.level in level_counts:
                level_counts[entry.level] += 1
            else:
                level_counts[entry.level] = level_counts.get(entry.level, 0) + 1

        level_rates = {}
        for lvl in level_counts:
            rate = (level_counts[lvl] / total * 100) if total > 0 else 0.0
            level_rates[lvl] = round(rate, 2)

        # Login metrics
        success_logins = sum(1 for e in self.filtered_entries if e.is_login_attempt and e.is_login_success)
        failed_logins = sum(1 for e in self.filtered_entries if e.is_login_attempt and not e.is_login_success)
        total_logins = success_logins + failed_logins

        if total_logins > 0:
            success_rate = round((success_logins / total_logins) * 100, 2)
            failure_rate = round((failed_logins / total_logins) * 100, 2)
        else:
            success_rate = 0.0
            failure_rate = 0.0

        # IP frequencies
        ip_list = [e.ip for e in self.filtered_entries if e.ip]
        ip_counts = Counter(ip_list)
        top_10_ips = ip_counts.most_common(10)

        # Security analysis
        detector = SecurityDetector(self.filtered_entries)
        brute_force_ips = detector.detect_brute_force(threshold=5)
        score, stars, reasons = detector.calculate_security_score()

        return {
            "total_entries": total,
            "level_counts": level_counts,
            "level_rates": level_rates,
            "login_success": success_logins,
            "login_failed": failed_logins,
            "login_success_rate": success_rate,
            "login_failure_rate": failure_rate,
            "top_ips": top_10_ips,
            "brute_force_ips": brute_force_ips,
            "security_score": score,
            "security_stars": stars,
            "security_reasons": reasons
        }
