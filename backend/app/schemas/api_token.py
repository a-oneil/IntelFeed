import uuid
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1)
    # A value without a UTC offset fails validation: it cannot be compared with the current time.
    expires_at: AwareDatetime | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"name": "node-red", "scopes": ["events:read", "api:read", "api:write"], "expires_at": None}
        }
    )


class ApiTokenRead(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ApiTokenCreated(ApiTokenRead):
    """The create response: the only time the secret itself is returned."""

    token: str
