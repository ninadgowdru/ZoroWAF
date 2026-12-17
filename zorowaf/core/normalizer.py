"""
ZoroWAF - Anti-Evasion Request Normalizer
Decodes multi-layered encodings (URL, IIS %uXXXX, HTML entities, Hex, Unicode,
MySQL conditional comments, Base64 fragments, and obfuscated SSRF IP formats)
to neutralize filter evasion before ML feature extraction.
"""
import re
import html
import base64
import ipaddress
import urllib.parse


class RequestNormalizer:
    def __init__(self, max_decode_passes: int = 4):
        self.max_decode_passes = max_decode_passes

    def normalize(self, raw_input: str) -> str:
        """
        Recursively decodes and standardizes payload text against common WAF bypasses.
        """
        if not raw_input or not isinstance(raw_input, str):
            return ""

        text = raw_input.strip()

        # Pass 1: Recursive URL, Plus, and IIS %uXXXX decoding
        for _ in range(self.max_decode_passes):
            prev = text
            try:
                text = re.sub(
                    r"%u([0-9a-fA-F]{4})",
                    lambda m: chr(int(m.group(1), 16)),
                    text,
                )
                text = urllib.parse.unquote_plus(text)
            except Exception:
                pass
            if text == prev:
                break

        # Pass 2: HTML Entity decoding (named & numeric, including missing semicolons)
        try:
            text = html.unescape(text)
            text = re.sub(
                r"&#x([0-9a-fA-F]{1,4});?",
                lambda m: chr(int(m.group(1), 16)),
                text,
            )
            text = re.sub(
                r"&#(\d{1,5});?",
                lambda m: chr(min(int(m.group(1)), 0x10FFFF)),
                text,
            )
        except Exception:
            pass

        # Pass 3: Hex & Unicode escape sequences (\x3c, \u003c, \u{3c})
        try:
            text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
            text = re.sub(r"\\u\{([0-9a-fA-F]{1,6})\}", lambda m: chr(int(m.group(1), 16)), text)
            text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
        except Exception:
            pass

        # Pass 4: Strip null bytes and normalize control/whitespace chars
        text = text.replace("\x00", "").replace("\r", " ").replace("\t", " ").replace("\n", " ")

        # Pass 5: Expose MySQL conditional comments (/*!50000UNION*/ -> UNION)
        # before stripping standard SQL inline comments (UN/**/ION -> UNION or space)
        text = re.sub(r"/\*!\d*\s*(.*?)\s*\*/", r" \1 ", text)
        # If comment splits an identifier with no spaces (e.g. UN/**/ION), keep joined view too
        collapsed_comments = re.sub(r"/\*.*?\*/", "", text)
        spaced_comments = re.sub(r"/\*.*?\*/", " ", text)
        if collapsed_comments != spaced_comments and "/*" in text:
            text = f"{spaced_comments} {collapsed_comments}"
        else:
            text = spaced_comments

        # Pass 6: Decode suspicious Base64 fragments
        b64_decoded = self._try_decode_base64_fragments(text)
        if b64_decoded:
            text = f"{text} {b64_decoded}"

        # Pass 7: Canonicalize obfuscated SSRF IP representations (decimal, hex, octal)
        ip_hints = self._extract_obfuscated_ip_hints(text)
        if ip_hints:
            text = f"{text} {' '.join(ip_hints)}"

        # Collapse excessive whitespace
        text = re.sub(r"\s+", " ", text).strip()
        return text

    def _try_decode_base64_fragments(self, text: str) -> str:
        """Looks for base64 fragments (e.g. data:text/html;base64,PHNjcmlwdD4=)"""
        matches = re.findall(r"(?:base64,)?([A-Za-z0-9+/]{12,}={0,2})", text)
        decoded_parts = []
        threat_markers = (
            "<script", "select", "union", "http:", "https:",
            "alert", "onerror", "passwd", "whoami", "/bin/sh",
        )
        for match in matches[:5]:
            try:
                padded = match + "=" * ((4 - len(match) % 4) % 4)
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
                low = decoded.lower()
                if any(kw in low for kw in threat_markers):
                    decoded_parts.append(decoded)
            except Exception:
                continue
        return " ".join(decoded_parts)

    def _extract_obfuscated_ip_hints(self, text: str) -> list:
        """
        Detects obfuscated IPv4 notations commonly used to bypass SSRF filters:
        - Decimal integer IPs (e.g. 2130706433 -> 127.0.0.1, 2852039166 -> 169.254.169.254)
        - Hex integer IPs (e.g. 0x7f000001 -> 127.0.0.1, 0x7f.0.0.1 -> 127.0.0.1)
        """
        hints = []
        if "://" not in text and not re.search(r"\b0x7f", text, re.IGNORECASE):
            return hints

        # Hex 32-bit IP (0x7f000001)
        for m in re.findall(r"\b0x([0-9a-fA-F]{8})\b", text):
            try:
                ip_obj = ipaddress.IPv4Address(int(m, 16))
                if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
                    hints.append(str(ip_obj))
            except Exception:
                pass

        # Dotted hex IP (0x7f.0.0.1)
        for m in re.findall(r"\b(0x[0-9a-fA-F]{1,2}\.(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\.(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\.(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))\b", text):
            try:
                octets = [int(part, 16) if part.lower().startswith("0x") else int(part) for part in m.split(".")]
                if all(0 <= o <= 255 for o in octets):
                    hints.append(".".join(str(o) for o in octets))
            except Exception:
                pass

        # Decimal 32-bit IP inside URL (http://2130706433/...)
        for m in re.findall(r"://(?:[^/@]+@)?(\d{8,10})(?:[:/?]|$)", text):
            try:
                val = int(m)
                if 0 <= val <= 0xFFFFFFFF:
                    ip_obj = ipaddress.IPv4Address(val)
                    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or val == 0:
                        hints.append(str(ip_obj))
            except Exception:
                pass

        return hints

    def canonicalize_url(self, url: str) -> str:
        """Canonicalize SSRF candidate URLs"""
        norm = self.normalize(url)
        parsed = urllib.parse.urlparse(norm)
        return urllib.parse.urlunparse(parsed)
