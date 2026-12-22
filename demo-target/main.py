from fastapi import FastAPI, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
import uvicorn

app = FastAPI(title="SentinelScope Demo Target - LOCAL SECURITY TEST TARGET — NOT FOR PRODUCTION")

# State variable for live demo patching
SECURE_MODE = False

class DynamicSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        
        # If in secure mode, apply patches!
        if SECURE_MODE:
            # 1. Apply Security Headers
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Content-Security-Policy"] = "default-src 'self'"
            
            # 2. Fix Insecure Cookies (Find and patch Set-Cookie headers)
            if "set-cookie" in response.headers:
                cookie_val = response.headers["set-cookie"]
                if "Secure" not in cookie_val:
                    response.headers["set-cookie"] = f"{cookie_val}; Secure; HttpOnly; SameSite=Strict"
                    
            # 3. Patch CORS (We can't easily remove the CORS middleware, but we can override the header)
            response.headers["Access-Control-Allow-Origin"] = "https://trusted-domain.com"
            
        return response

app.add_middleware(DynamicSecurityMiddleware)

# Overly permissive CORS configuration (Vulnerability)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def root(response: Response):
    # Missing security headers (No HSTS, No X-Frame-Options, No Content-Security-Policy)
    # Note: FastAPI sets no security headers by default, which is perfect for this demo.
    
    # Insecure cookie configuration (Missing Secure and HttpOnly flags)
    response.set_cookie(key="session_id", value="insecure_demo_session_12345")
    
    return {
        "message": "Welcome to the SentinelScope Demo Target.",
        "warning": "LOCAL SECURITY TEST TARGET — NOT FOR PRODUCTION",
        "description": "This application is intentionally vulnerable to non-destructive attacks for testing SentinelScope."
    }

@app.get("/api/v1/users")
async def get_users():
    # Harmless information disclosure (Exposing internal server info in response)
    return {
        "users": [
            {"id": 1, "username": "admin", "role": "superuser"},
            {"id": 2, "username": "test_user", "role": "user"}
        ],
        "_debug_info": {
            "backend_server": "ubuntu-internal-01.local",
            "db_connection": "postgres://demo:demo@internal-db:5432/demo",
            "version": "1.0.0-dev"
        }
    } if not SECURE_MODE else {
        "users": [
            {"id": 1, "username": "admin", "role": "superuser"},
            {"id": 2, "username": "test_user", "role": "user"}
        ]
    }

@app.get("/api/admin/toggle-secure")
async def toggle_secure():
    global SECURE_MODE
    SECURE_MODE = not SECURE_MODE
    return {"status": "success", "secure_mode": SECURE_MODE, "message": "Demo target security patches applied!" if SECURE_MODE else "Demo target vulnerabilities restored!"}

@app.post("/api/v1/update-profile")
async def update_profile():
    # Missing CSRF protection indicator where technically applicable
    # A POST request that doesn't check for CSRF tokens or SameSite cookies
    return {"status": "success", "message": "Profile updated successfully"}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=True)
