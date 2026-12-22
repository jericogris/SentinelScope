"""
DiscoveryResult Data Model
Fully decoupled, serializable data structures representing the discovered attack surface.
Independent from database ORM and user interface layers.
"""
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field, ConfigDict


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DiscoveredParameter(BaseModel):
    """Represents a discovered HTTP parameter (query string, body parameter, path variable)."""
    name: str
    param_type: str = "query"  # query, body, path, header
    sample_value: Optional[str] = None
    required: bool = False


class DiscoveredInputField(BaseModel):
    """Represents an input field within an HTML form."""
    name: str
    field_type: str = "text"  # text, password, email, hidden, checkbox, radio, file, submit
    value: Optional[str] = None
    required: bool = False
    placeholder: Optional[str] = None


class DiscoveredForm(BaseModel):
    """Represents an HTML form extracted from an application page."""
    action: str
    method: str = "GET"
    inputs: List[DiscoveredInputField] = Field(default_factory=list)
    has_csrf_token: bool = False
    csrf_param_name: Optional[str] = None
    is_auth_related: bool = False
    source_page: Optional[str] = None


class DiscoveredCookie(BaseModel):
    """Represents a cookie observed during passive or browser discovery."""
    name: str
    value_preview: str = ""
    domain: Optional[str] = None
    path: Optional[str] = None
    secure: bool = False
    httponly: bool = False
    samesite: Optional[str] = None  # Strict, Lax, None, or empty
    expires: Optional[str] = None
    is_session: bool = False


class DiscoveredResource(BaseModel):
    """Represents a client-side resource (script, stylesheet, font, media)."""
    url: str
    resource_type: str  # script, stylesheet, image, font, media, manifest
    initiator: Optional[str] = None
    size_bytes: Optional[int] = None


class AuthBoundary(BaseModel):
    """
    Represents an identified authentication boundary.
    Identified safely via:
    - 401 Unauthorized / 403 Forbidden responses
    - Automated redirects to login/SSO pages
    - Login / authentication form submissions
    - WWW-Authenticate challenges
    """
    url: str
    boundary_type: str  # status_401, status_403, login_redirect, auth_form, auth_challenge
    status_code: Optional[int] = None
    detail: str = ""
    redirect_url: Optional[str] = None
    form_action: Optional[str] = None


class DiscoveredEndpoint(BaseModel):
    """
    Represents an individual discovered endpoint.
    Strictly conforms to required persistence attributes:
    - URL
    - method
    - source
    - parameters
    - authentication_required
    - content_type
    - status_code
    - discovered_at
    """
    model_config = ConfigDict(extra="ignore")

    url: str
    method: str = "GET"
    source: str = "crawler"  # crawler, playwright, form_action, api_probe, passive_traffic
    parameters: Dict[str, Any] = Field(default_factory=dict)
    authentication_required: bool = False
    content_type: str = "text/html"
    status_code: int = 200
    discovered_at: datetime = Field(default_factory=utcnow)
    headers: Dict[str, str] = Field(default_factory=dict)
    response_time_ms: Optional[float] = None


class DiscoveryResult(BaseModel):
    """
    Complete decoupled container for passive surface discovery results.
    Independent from UI frameworks and SQLAlchemy databases.
    """
    target_id: Optional[str] = None
    base_url: str
    scan_id: Optional[str] = None
    start_time: datetime = Field(default_factory=utcnow)
    end_time: Optional[datetime] = None
    duration_seconds: float = 0.0

    # Discovered components
    pages: List[str] = Field(default_factory=list)
    routes: List[str] = Field(default_factory=list)
    endpoints: List[DiscoveredEndpoint] = Field(default_factory=list)
    api_endpoints: List[DiscoveredEndpoint] = Field(default_factory=list)
    forms: List[DiscoveredForm] = Field(default_factory=list)
    http_methods: List[str] = Field(default_factory=list)
    cookies: List[DiscoveredCookie] = Field(default_factory=list)
    security_headers: Dict[str, Optional[str]] = Field(default_factory=dict)
    client_resources: List[DiscoveredResource] = Field(default_factory=list)
    auth_boundaries: List[AuthBoundary] = Field(default_factory=list)
    technologies: Dict[str, str] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def add_endpoint(self, endpoint: DiscoveredEndpoint) -> None:
        """Adds an endpoint deduplicating by URL and HTTP method."""
        normalized_url = endpoint.url.split("#")[0]
        normalized_method = endpoint.method.upper()

        for ep in self.endpoints:
            if ep.url.split("#")[0] == normalized_url and ep.method.upper() == normalized_method:
                # Merge parameters if new ones found
                if endpoint.parameters:
                    for k, v in endpoint.parameters.items():
                        if k not in ep.parameters:
                            ep.parameters[k] = v
                return

        endpoint.url = normalized_url
        endpoint.method = normalized_method
        self.endpoints.append(endpoint)

        if normalized_method not in self.http_methods:
            self.http_methods.append(normalized_method)

    def add_page(self, page_url: str) -> None:
        """Adds a discovered application page without duplicates."""
        clean = page_url.split("#")[0]
        if clean not in self.pages:
            self.pages.append(clean)

    def add_route(self, route_path: str) -> None:
        """Adds an identified route path (e.g. /dashboard, /api/v1/auth)."""
        clean = route_path.strip()
        if clean and clean not in self.routes:
            self.routes.append(clean)

    def add_form(self, form: DiscoveredForm) -> None:
        """Adds a form if not already recorded for the same action and input signature."""
        input_names = sorted([inp.name for inp in form.inputs])
        for existing in self.forms:
            if existing.action == form.action and existing.method == form.method:
                existing_inputs = sorted([inp.name for inp in existing.inputs])
                if existing_inputs == input_names:
                    return
        self.forms.append(form)

    def add_cookie(self, cookie: DiscoveredCookie) -> None:
        """Adds a discovered cookie without duplicates."""
        for c in self.cookies:
            if c.name == cookie.name and c.domain == cookie.domain:
                return
        self.cookies.append(cookie)

    def add_resource(self, resource: DiscoveredResource) -> None:
        """Adds a client-side resource without duplicates."""
        clean = resource.url.split("#")[0]
        for r in self.client_resources:
            if r.url == clean:
                return
        resource.url = clean
        self.client_resources.append(resource)

    def add_auth_boundary(self, boundary: AuthBoundary) -> None:
        """Adds an authentication boundary record."""
        for b in self.auth_boundaries:
            if b.url == boundary.url and b.boundary_type == boundary.boundary_type:
                return
        self.auth_boundaries.append(boundary)

    def get_summary(self) -> Dict[str, int]:
        """Provides high-level summary counts for UI/API consumption."""
        return {
            "total_endpoints": len(self.endpoints),
            "total_pages": len(self.pages),
            "total_routes": len(self.routes),
            "total_forms": len(self.forms),
            "total_api_endpoints": len(self.api_endpoints),
            "total_cookies": len(self.cookies),
            "total_client_resources": len(self.client_resources),
            "total_auth_boundaries": len(self.auth_boundaries),
            "total_http_methods": len(self.http_methods),
        }
