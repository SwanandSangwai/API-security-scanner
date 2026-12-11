from pydantic import BaseModel, Field


class ScanCreate(BaseModel):
    name: str
    base_url: str


class AuthTestRequest(BaseModel):
    valid_token: str | None = None
    auth_header_name: str = "Authorization"
    auth_scheme: str = "Bearer"


class AuthzTestRequest(BaseModel):
    low_token: str | None = None
    high_token: str | None = None
    object_id_low: str | None = None
    object_id_high: str | None = None
    auth_header_name: str = "Authorization"
    auth_scheme: str = "Bearer"
    allow_mutating_tests: bool = False


class ConfigTestRequest(BaseModel):
    token: str | None = None
    auth_header_name: str = "Authorization"
    auth_scheme: str = "Bearer"
    rate_limit_burst: int = Field(default=15, ge=1, le=100)
    rate_limit_endpoints: int = Field(default=2, ge=0, le=20)
