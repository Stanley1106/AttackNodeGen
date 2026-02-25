"""Centralized configuration for cti-flow.

Settings are loaded from (in priority order):
  1. Explicit CLI flags
  2. Environment variables
  3. .env file in the project root
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """All cti-flow settings in one place."""

    # -- LLM credentials ----------------------------------------------------
    openai_api_key: str | None = Field(default=None, description="OpenAI API key.")
    gemini_api_key: str | None = Field(default=None, description="Google Gemini API key.")
    llm_base_url: str | None = Field(default=None, description="Custom OpenAI-compatible base URL.")
    llm_model: str | None = Field(default=None, description="Model name override.")

    # -- Text processing ----------------------------------------------------
    max_chars: int = Field(default=15000, description="Max characters sent to the LLM.")

    # -- Rendering ----------------------------------------------------------
    mmdc_path: str = Field(default="mmdc", description="Path to the mmdc binary.")
    output_width: int = Field(default=2048, description="Rendered image width in pixels.")
    output_bg: str = Field(default="white", description="Rendered image background colour.")

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

    # -- Resolved properties ------------------------------------------------

    @property
    def resolved_model(self) -> str:
        """Return the effective model name."""
        if self.llm_model:
            return self.llm_model
        if self.gemini_api_key:
            return "gemini-2.0-flash-lite"
        return "gpt-4o-mini"

    @property
    def resolved_base_url(self) -> str | None:
        """Return the effective API base URL."""
        if self.llm_base_url:
            return self.llm_base_url
        if self.gemini_api_key:
            return "https://generativelanguage.googleapis.com/v1beta/openai/"
        return None

    @property
    def resolved_api_key(self) -> str | None:
        """Return the effective API key."""
        if self.openai_api_key:
            return self.openai_api_key
        return self.gemini_api_key
