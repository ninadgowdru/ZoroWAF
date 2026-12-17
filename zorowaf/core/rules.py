"""
ZoroWAF - Hybrid Deterministic Rule & Virtual Patching Engine
Provides deterministic defense-in-depth alongside ML classification:
- IP Allowlist / Blocklist with CIDR subnet support
- Virtual Patching rules for zero-day signatures (e.g. Log4Shell JNDI, /.env, /.git)
"""
import ipaddress
import re
from typing import Dict, Any, List, Optional, Tuple


DEFAULT_VIRTUAL_PATCH_RULES = [
    {
        "id": "VP-LOG4SHELL-001",
        "name": "Log4j JNDI Injection (CVE-2021-44228)",
        "attack_type": "RCE_JNDI",
        "pattern": r"\$\{(?:jndi|lower|upper|env):[^}]*(?:ldap|ldaps|rmi|dns|iiop|corba|http)://",
        "severity": "CRITICAL",
        "enabled": True,
    },
    {
        "id": "VP-SENSITIVE-002",
        "name": "Sensitive Config / VCS Exposure (/.env, /.git)",
        "attack_type": "PATH_TRAVERSAL",
        "pattern": r"(?:^|/)(?:\.env(?:\.local|\.prod|\.bak)?|\.git/(?:config|head|index)|\.svn/entries|\.aws/credentials)(?:$|\?)",
        "severity": "HIGH",
        "enabled": True,
    },
]


class HybridRuleEngine:
    def __init__(self):
        self.ip_allowlist: List[str] = []
        self.ip_blocklist: List[str] = []
        self.rules: List[Dict[str, Any]] = [dict(r) for r in DEFAULT_VIRTUAL_PATCH_RULES]
        self._compiled: Dict[str, re.Pattern] = {}
        self._compile_rules()

    def _compile_rules(self):
        self._compiled = {}
        for rule in self.rules:
            if rule.get("enabled", True):
                try:
                    self._compiled[rule["id"]] = re.compile(rule["pattern"], re.IGNORECASE)
                except re.error:
                    pass

    def _ip_matches_list(self, client_ip: str, ip_list: List[str]) -> bool:
        try:
            addr = ipaddress.ip_address(client_ip)
        except ValueError:
            return client_ip in ip_list

        for entry in ip_list:
            try:
                if "/" in entry:
                    if addr in ipaddress.ip_network(entry, strict=False):
                        return True
                elif addr == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                if client_ip == entry:
                    return True
        return False

    def check_ip_policy(self, client_ip: str) -> Optional[str]:
        """
        Returns 'ALLOW', 'BLOCK', or None (continue to inspection).
        Blocklist takes precedence over allowlist.
        """
        if self._ip_matches_list(client_ip, self.ip_blocklist):
            return "BLOCK"
        if self._ip_matches_list(client_ip, self.ip_allowlist):
            return "ALLOW"
        return None

    def add_ip_block(self, ip_or_cidr: str):
        if ip_or_cidr not in self.ip_blocklist:
            self.ip_blocklist.append(ip_or_cidr)

    def remove_ip_block(self, ip_or_cidr: str) -> bool:
        if ip_or_cidr in self.ip_blocklist:
            self.ip_blocklist.remove(ip_or_cidr)
            return True
        return False

    def add_ip_allow(self, ip_or_cidr: str):
        if ip_or_cidr not in self.ip_allowlist:
            self.ip_allowlist.append(ip_or_cidr)

    def add_rule(self, rule_id: str, name: str, attack_type: str, pattern: str, severity: str = "HIGH") -> Dict[str, Any]:
        # Validate regex before inserting
        compiled = re.compile(pattern, re.IGNORECASE)
        rule = {
            "id": rule_id,
            "name": name,
            "attack_type": attack_type,
            "pattern": pattern,
            "severity": severity,
            "enabled": True,
        }
        self.rules = [r for r in self.rules if r["id"] != rule_id]
        self.rules.append(rule)
        self._compiled[rule_id] = compiled
        return rule

    def match_virtual_patches(self, candidates: List[Tuple[str, str]]) -> Optional[Dict[str, Any]]:
        """
        Checks normalized or raw candidates against enabled virtual patch rules.
        Returns matched rule metadata + location + payload, or None.
        """
        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            pat = self._compiled.get(rule["id"])
            if not pat:
                continue
            for loc, payload in candidates:
                if payload and pat.search(payload):
                    return {
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "attack_type": rule["attack_type"],
                        "severity": rule["severity"],
                        "location": loc,
                        "payload": payload,
                    }
        return None
