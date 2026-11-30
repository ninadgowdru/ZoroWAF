"""
ZoroWAF - Security Block Page Generator
Generates responsive, professional 403 Forbidden threat pages
modeled after enterprise WAF solutions (Cloudflare / AWS WAF / Akamai).
"""

def generate_block_html(incident: dict) -> str:
    incident_id = incident.get("incident_id", "ZWAF-UNKNOWN")
    attack_type = incident.get("attack_type", "SECURITY_VIOLATION")
    confidence = incident.get("confidence", 0.99)
    client_ip = incident.get("client_ip", "127.0.0.1")
    timestamp = incident.get("timestamp", "Just now")
    location = incident.get("location", "Request Parameter")
    explanation = incident.get("explanation", "Malicious activity identified.")

    conf_pct = f"{confidence * 100:.1f}%"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>403 Forbidden | ZoroWAF Protection</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background-color: #0b0f19;
            color: #e2e8f0;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
            padding: 24px;
        }}
        .card {{
            background: #111827;
            border: 1px solid #dc2626;
            box-shadow: 0 20px 40px -15px rgba(220, 38, 38, 0.3);
            border-radius: 16px;
            max-width: 620px;
            width: 100%;
            padding: 40px;
            position: relative;
            overflow: hidden;
        }}
        .badge-header {{
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: rgba(220, 38, 38, 0.15);
            color: #ef4444;
            padding: 6px 14px;
            border-radius: 9999px;
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.5px;
            text-transform: uppercase;
            margin-bottom: 20px;
            border: 1px solid rgba(239, 68, 68, 0.3);
        }}
        .badge-header .dot {{
            width: 8px;
            height: 8px;
            background-color: #ef4444;
            border-radius: 50%;
            box-shadow: 0 0 8px #ef4444;
        }}
        h1 {{
            font-size: 28px;
            font-weight: 800;
            color: #ffffff;
            margin-bottom: 12px;
            line-height: 1.2;
        }}
        p.subtitle {{
            color: #94a3b8;
            font-size: 15px;
            line-height: 1.6;
            margin-bottom: 28px;
        }}
        .details-box {{
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 28px;
        }}
        .detail-row {{
            display: flex;
            justify-content: space-between;
            padding: 9px 0;
            border-bottom: 1px solid #1e293b;
            font-size: 14px;
        }}
        .detail-row:last-child {{
            border-bottom: none;
            padding-bottom: 0;
        }}
        .detail-label {{
            color: #64748b;
            font-weight: 500;
        }}
        .detail-value {{
            color: #f1f5f9;
            font-weight: 600;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }}
        .tag-threat {{
            background: rgba(239, 68, 68, 0.2);
            color: #f87171;
            padding: 2px 8px;
            border-radius: 4px;
        }}
        .footer {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-top: 1px solid #1e293b;
            padding-top: 20px;
            font-size: 13px;
            color: #64748b;
        }}
        .footer a {{
            color: #38bdf8;
            text-decoration: none;
        }}
        .waf-brand {{
            display: flex;
            align-items: center;
            gap: 8px;
            font-weight: 700;
            color: #cbd5e1;
        }}
        .shield-icon {{
            color: #ef4444;
            font-size: 18px;
        }}
    </style>
</head>
<body>
    <div class="card">
        <div class="badge-header">
            <span class="dot"></span>
            Security Threat Mitigated
        </div>
        <h1>403 Forbidden</h1>
        <p class="subtitle">
            Your request was analyzed by <strong>ZoroWAF</strong>'s Machine Learning inspection engine and blocked due to a detected critical web vulnerability pattern.
        </p>

        <div class="details-box">
            <div class="detail-row">
                <span class="detail-label">Incident ID</span>
                <span class="detail-value">{incident_id}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Threat Classification</span>
                <span class="detail-value"><span class="tag-threat">{attack_type}</span></span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Model Confidence</span>
                <span class="detail-value">{conf_pct}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Detection Vector</span>
                <span class="detail-value">{location}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Client IP</span>
                <span class="detail-value">{client_ip}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Timestamp (UTC)</span>
                <span class="detail-value">{timestamp}</span>
            </div>
        </div>

        <div class="footer">
            <div class="waf-brand">
                <span class="shield-icon">🛡️</span> ZoroWAF AI Engine v1.0
            </div>
            <div>
                Contact your site administrator with Incident ID.
            </div>
        </div>
    </div>
</body>
</html>
"""
