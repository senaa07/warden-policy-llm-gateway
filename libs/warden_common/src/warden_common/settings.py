"""Settings shared by every Python service, read from the environment."""

from typing import Self

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class CommonSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", populate_by_name=True)

    service_name: str = Field(default="unknown", validation_alias="WARDEN_SERVICE_NAME")
    service_secret: SecretStr = Field(validation_alias=AliasChoices("WARDEN_SERVICE_SECRET"))
    database_url: str = Field(default="", validation_alias="WARDEN_DATABASE_URL")
    redis_url: str = Field(default="", validation_alias="REDIS_URL")
    langfuse_host: str = Field(default="", validation_alias="LANGFUSE_HOST")
    langfuse_public_key: str = Field(default="", validation_alias="LANGFUSE_PUBLIC_KEY")
    langfuse_secret_key: str = Field(default="", validation_alias="LANGFUSE_SECRET_KEY")

    @field_validator("service_secret")
    @classmethod
    def _secret_not_empty(cls, v: SecretStr) -> SecretStr:
        if not v.get_secret_value():
            raise ValueError("WARDEN_SERVICE_SECRET must not be empty")
        return v

    @classmethod
    def from_env(cls) -> Self:
        """Load from the environment (mypy can't see that aliases are filled from env)."""
        return cls()  # type: ignore[call-arg]
