"""
Detector module for Python Log Analyzer.
Responsible for analyzing security metrics such as login attempts, brute-force patterns,
and computing a comprehensive Security Score with reasoning details.
"""

import logging
from typing import List, Dict, Tuple
from parser import LogEntry

# Initialize module logger
logger = logging.getLogger(__name__)

class SecurityDetector:
    """Analyzes LogEntry records to extract security incidents and compute a security score."""

    def __init__(self, entries: List[LogEntry]):
        """
        Initializes the detector with parsed log entries.
        
        Args:
            entries (List[LogEntry]): A list of structured log entries.
        """
        self.entries = entries

    def detect_failed_logins(self) -> List[LogEntry]:
        """Returns all entries corresponding to failed login attempts."""
        return [e for e in self.entries if e.is_login_attempt and not e.is_login_success]

    def detect_successful_logins(self) -> List[LogEntry]:
        """Returns all entries corresponding to successful logins."""
        return [e for e in self.entries if e.is_login_attempt and e.is_login_success]

    def detect_brute_force(self, threshold: int = 5) -> Dict[str, int]:
        """
        Detects brute-force attacks by grouping failed logins per IP address.
        
        Args:
            threshold (int): Minimum number of failed login attempts to qualify as brute force. Default is 5.
            
        Returns:
            Dict[str, int]: Dictionary mapping suspicious IP addresses to their failed attempt counts.
        """
        failed_attempts: Dict[str, int] = {}
        for entry in self.entries:
            if entry.is_login_attempt and not entry.is_login_success:
                if entry.ip:
                    failed_attempts[entry.ip] = failed_attempts.get(entry.ip, 0) + 1
                    
        brute_force_ips = {ip: count for ip, count in failed_attempts.items() if count >= threshold}
        logger.debug(f"Brute-force scan complete. Identified {len(brute_force_ips)} IPs above threshold.")
        return brute_force_ips

    def calculate_security_score(self) -> Tuple[int, str, List[str]]:
        """
        Calculates the security score of the analyzed logs out of 100.
        
        Rules:
        - Base: 100 points
        - Critical log penalty: -5 per entry (max deduction: 20 points)
        - Error log penalty: -2 per entry (max deduction: 20 points)
        - Brute-force IP penalty: -10 per unique IP (max deduction: 40 points)
        - Failed login penalty: -1 per attempt (max deduction: 20 points)
        
        Returns:
            Tuple[int, str, List[str]]: 
                - Score (int: 0-100)
                - Rating Stars (str: e.g., '★★★★☆')
                - Checklist Reasons (List[str])
        """
        score = 100
        reasons: List[str] = []

        # Count levels
        critical_count = sum(1 for e in self.entries if e.level == "CRITICAL")
        error_count = sum(1 for e in self.entries if e.level == "ERROR")
        
        # Calculate login states
        failed_logins = self.detect_failed_logins()
        brute_force_ips = self.detect_brute_force(threshold=5)

        # Deductions
        crit_deduction = min(critical_count * 5, 20)
        err_deduction = min(error_count * 2, 20)
        bf_deduction = min(len(brute_force_ips) * 10, 40)
        fail_deduction = min(len(failed_logins) * 1, 20)

        score -= (crit_deduction + err_deduction + bf_deduction + fail_deduction)
        score = max(0, min(score, 100))

        # Build reasons checklist
        # 1. Critical logs check
        if critical_count == 0:
            reasons.append("✓ No critical alerts detected")
        else:
            reasons.append(f"⚠ Critical system alerts detected ({critical_count} criticals)")

        # 2. Error logs check
        if error_count == 0:
            reasons.append("✓ No errors detected")
        elif error_count <= 5:
            reasons.append(f"✓ Low number of errors ({error_count} errors)")
        else:
            reasons.append(f"⚠ Multiple error logs detected ({error_count} errors)")

        # 3. Failed logins check
        if len(failed_logins) == 0:
            reasons.append("✓ No failed login attempts")
        elif len(brute_force_ips) == 0:
            reasons.append(f"✓ Few failed logins ({len(failed_logins)} failures)")

        # 4. Brute-force check
        if len(brute_force_ips) == 0:
            reasons.append("✓ No brute-force signatures found")
        else:
            plural = "s" if len(brute_force_ips) > 1 else ""
            reasons.append(f"⚠ Brute-force activity detected from {len(brute_force_ips)} IP{plural}")

        # Map score to star rating
        if score >= 90:
            stars = "★★★★★"
        elif score >= 70:
            stars = "★★★★☆"
        elif score >= 50:
            stars = "★★★☆☆"
        elif score >= 30:
            stars = "★★☆☆☆"
        else:
            stars = "★☆☆☆☆"

        logger.debug(f"Security score calculated: {score}/100 ({stars})")
        return score, stars, reasons
