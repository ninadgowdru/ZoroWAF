"""
ZoroWAF - Sliding-Window Rate Limiter & Auto-Ban Engine
Protects upstream services against L7 HTTP floods, brute-force attacks,
and repeat-offender vulnerability scanners.
"""
import time
import threading
from collections import defaultdict, deque
from typing import Dict, Any, Optional, Tuple


class RateLimiter:
    def __init__(
        self,
        max_requests: int = 120,
        window_seconds: int = 60,
        auto_ban_strikes: int = 10,
        auto_ban_duration: int = 300,
    ):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.auto_ban_strikes = auto_ban_strikes
        self.auto_ban_duration = auto_ban_duration
        self._lock = threading.RLock()
        self._request_logs: Dict[str, deque] = defaultdict(deque)
        self._attack_strikes: Dict[str, deque] = defaultdict(deque)
        self._banned_ips: Dict[str, Dict[str, Any]] = {}
        self.total_rate_limited: int = 0

    def is_banned(self, client_ip: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        with self._lock:
            ban_info = self._banned_ips.get(client_ip)
            if not ban_info:
                return False, None
            now = time.time()
            if now >= ban_info["expires_at"]:
                del self._banned_ips[client_ip]
                return False, None
            remaining = int(max(1, ban_info["expires_at"] - now))
            return True, {
                "ip": client_ip,
                "reason": ban_info["reason"],
                "retry_after": remaining,
            }

    def check_rate_limit(self, client_ip: str) -> Tuple[bool, int, int]:
        """
        Checks sliding-window quota for client_ip.
        Returns: (allowed, remaining_quota, retry_after_seconds)
        """
        now = time.time()
        cutoff = now - self.window_seconds

        with self._lock:
            q = self._request_logs[client_ip]
            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= self.max_requests:
                self.total_rate_limited += 1
                retry_after = int(max(1, (q[0] + self.window_seconds) - now))
                return False, 0, retry_after

            q.append(now)
            remaining = max(0, self.max_requests - len(q))
            return True, remaining, 0

    def record_attack_strike(self, client_ip: str) -> bool:
        """
        Records a malicious request strike. Returns True if the IP was auto-banned.
        """
        now = time.time()
        cutoff = now - self.window_seconds
        with self._lock:
            strikes = self._attack_strikes[client_ip]
            while strikes and strikes[0] <= cutoff:
                strikes.popleft()
            strikes.append(now)

            if len(strikes) >= self.auto_ban_strikes:
                self._banned_ips[client_ip] = {
                    "reason": f"Auto-banned after {len(strikes)} malicious attack attempts in {self.window_seconds}s",
                    "banned_at": now,
                    "expires_at": now + self.auto_ban_duration,
                }
                strikes.clear()
                return True
            return False

    def ban_ip(self, client_ip: str, duration_seconds: Optional[int] = None, reason: str = "Manual administrator block"):
        dur = duration_seconds if duration_seconds is not None else self.auto_ban_duration
        now = time.time()
        with self._lock:
            self._banned_ips[client_ip] = {
                "reason": reason,
                "banned_at": now,
                "expires_at": now + dur,
            }

    def unban_ip(self, client_ip: str) -> bool:
        with self._lock:
            removed = self._banned_ips.pop(client_ip, None) is not None
            self._attack_strikes.pop(client_ip, None)
            return removed

    def get_banned_ips(self) -> Dict[str, Dict[str, Any]]:
        now = time.time()
        with self._lock:
            expired = [ip for ip, info in self._banned_ips.items() if now >= info["expires_at"]]
            for ip in expired:
                del self._banned_ips[ip]
            return {
                ip: {
                    "reason": info["reason"],
                    "remaining_seconds": int(max(0, info["expires_at"] - now)),
                }
                for ip, info in self._banned_ips.items()
            }

    def reset(self):
        with self._lock:
            self._request_logs.clear()
            self._attack_strikes.clear()
            self._banned_ips.clear()
            self.total_rate_limited = 0
