"""
ZoroWAF - Mock Upstream Target Application
Simulates a typical production web app with endpoints susceptible to:
- SQL Injection (Search / Auth)
- Cross-Site Scripting (Comments / Profile)
- Server-Side Request Forgery (URL Preview / Fetcher)
Used for live WAF demonstration and protection verification.
"""
from fastapi import FastAPI, Query, Form, Body
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional, List, Dict

mock_app = FastAPI(
    title="Target Web Application (Vulnerable Upstream Demo)",
    description="Upstream application protected behind ZoroWAF reverse proxy",
    version="1.0.0"
)
backend_app = mock_app

# Mock in-memory database
USERS_DB = [
    {"id": 1, "username": "admin", "role": "administrator"},
    {"id": 2, "username": "alice", "role": "developer"},
    {"id": 3, "username": "bob", "role": "analyst"}
]

COMMENTS_DB = [
    {"id": 1, "author": "Alice", "content": "Welcome to our new application portal!"},
    {"id": 2, "author": "Bob", "content": "Loving the new dashboard design."}
]

@mock_app.get("/", response_class=HTMLResponse)
def index():
    return """<!DOCTYPE html>
<html>
<head>
    <title>E-Corp Internal Portal</title>
    <style>
        body { font-family: sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; }
        .card { background: #1e293b; padding: 25px; border-radius: 8px; max-width: 700px; margin: 0 auto; }
        h1 { color: #38bdf8; }
        .endpoint { background: #334155; padding: 12px; border-radius: 6px; margin: 10px 0; font-family: monospace; }
        .badge { background: #10b981; color: white; padding: 2px 6px; border-radius: 4px; font-size: 11px; }
    </style>
</head>
<body>
    <div class="card">
        <h1>E-Corp Internal Portal <span class="badge">ONLINE</span></h1>
        <p>This backend server is running behind <strong>ZoroWAF AI Protection</strong>.</p>
        <p>Available endpoints:</p>
        <div class="endpoint">GET /api/search?q=query (Product Search)</div>
        <div class="endpoint">POST /api/login (User Authentication)</div>
        <div class="endpoint">POST /api/comments (Discussion Board)</div>
        <div class="endpoint">GET /api/fetch_preview?url=http://... (External Link Fetcher)</div>
    </div>
</body>
</html>"""

@mock_app.get("/api/health")
def health():
    return {"status": "healthy", "service": "upstream_backend", "version": "1.0.0"}

@mock_app.get("/search")
@mock_app.get("/api/search")
def search(q: str = Query(..., description="Search keyword")):
    return {
        "status": "success",
        "query": q,
        "results": [
            {"id": 101, "title": f"Result matching '{q}'", "score": 0.95},
            {"id": 102, "title": f"Related item for '{q}'", "score": 0.82}
        ]
    }

class LoginRequest(BaseModel):
    username: str
    password: str

@mock_app.post("/login")
@mock_app.post("/api/login")
def login(creds: LoginRequest):
    return {
        "status": "authenticated",
        "user": creds.username,
        "session_token": "mock_jwt_token_safe_traffic"
    }

class CommentRequest(BaseModel):
    author: Optional[str] = "Anonymous"
    comment: Optional[str] = None
    content: Optional[str] = None

@mock_app.get("/comments")
@mock_app.get("/api/comments")
def get_comments():
    return {"status": "success", "comments": COMMENTS_DB}

@mock_app.post("/comments")
@mock_app.post("/api/comments")
def post_comment(c: CommentRequest):
    text = c.comment or c.content or ""
    new_comment = {"id": len(COMMENTS_DB) + 1, "author": c.author, "content": text}
    COMMENTS_DB.append(new_comment)
    return {"status": "created", "comment": new_comment}

@mock_app.get("/profile")
@mock_app.get("/api/profile")
def get_profile(id: str = "1"):
    return {
        "status": "success",
        "user_id": id,
        "username": f"user_{id}",
        "role": "authenticated_user",
        "department": "Engineering"
    }

class PreviewRequest(BaseModel):
    url: Optional[str] = ""

@mock_app.post("/fetch_preview")
@mock_app.get("/fetch_preview")
@mock_app.post("/api/fetch_preview")
@mock_app.get("/api/fetch_preview")
def fetch_preview(req: Optional[PreviewRequest] = None, url: Optional[str] = None):
    target = (req.url if req and req.url else url) or ""
    return {
        "status": "fetched",
        "url": target,
        "content_length": 1024,
        "mime_type": "text/html"
    }

@mock_app.get("/download")
@mock_app.get("/api/download")
def download_file(file: str = "readme.txt"):
    return {"status": "ok", "file": file, "size_bytes": 2048}

@mock_app.post("/ping")
@mock_app.post("/api/ping")
def ping_host(payload: dict):
    return {"status": "ok", "host": payload.get("host", "8.8.8.8"), "rtt_ms": 12.4}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(mock_app, host="127.0.0.1", port=8080)
