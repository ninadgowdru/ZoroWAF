"""
ZoroWAF - Anti-Evasion Request Normalizer
Decodes multi-layered encodings (URL, HTML entities, Hex, Unicode, Base64 hints)
to neutralize obfuscation before ML feature extraction.
"""
import re
import urllib.parse
import html
import base64

class RequestNormalizer:
    def __init__(self, max_decode_passes: int = 3):
        self.max_decode_passes = max_decode_passes

    def normalize(self, raw_input: str) -> str:
        """
        Recursively decodes and standardizes payload text.
        """
        if not raw_input or not isinstance(raw_input, str):
            return ""

        text = raw_input.strip()
        
        # Pass 1: Recursive URL & Percent decoding
        for _ in range(self.max_decode_passes):
            prev = text
            try:
                text = urllib.parse.unquote_plus(text)
            except Exception:
                pass
            if text == prev:
                break

        # Pass 2: HTML Entity decoding (e.g., &lt;script&gt;, &#x3C;)
        try:
            text = html.unescape(text)
        except Exception:
            pass

        # Pass 3: Hex & Unicode escape sequences (e.g. \x3c, \u003c)
        try:
            text = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), text)
            text = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), text)
        except Exception:
            pass

        # Pass 4: Clean null bytes and carriage returns
        text = text.replace('\x00', '').replace('\r', '')

        # Pass 5: Compress SQL inline comments like /**/ into whitespace
        text = re.sub(r'/\*.*?\*/', ' ', text)

        # Pass 6: Check for base64 encoded strings if relevant
        b64_decoded = self._try_decode_base64_fragments(text)
        if b64_decoded and b64_decoded != text:
            text = f"{text} {b64_decoded}"

        # Collapse excessive whitespace
        text = re.sub(r'\s+', ' ', text)
        return text

    def _try_decode_base64_fragments(self, text: str) -> str:
        """Looks for base64 fragments (e.g. data:text/html;base64,PHNjcmlwdD4=)"""
        matches = re.findall(r'(?:base64,)?([A-Za-z0-9+/]{12,}={0,2})', text)
        decoded_parts = []
        for match in matches:
            try:
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                if any(kw in decoded.lower() for kw in ['<script', 'select', 'union', 'http:', 'alert']):
                    decoded_parts.append(decoded)
            except Exception:
                continue
        return " ".join(decoded_parts)

    def canonicalize_url(self, url: str) -> str:
        """Canonicalize SSRF candidate URLs"""
        norm = self.normalize(url)
        # Lowercase protocol and host
        parsed = urllib.parse.urlparse(norm)
        return urllib.parse.urlunparse(parsed)

