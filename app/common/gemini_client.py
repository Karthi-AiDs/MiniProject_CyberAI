"""Google Gemini client helper for CyberSentinel."""

from __future__ import annotations

import os
from functools import lru_cache

from dotenv import load_dotenv
from google import genai

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"


@lru_cache(maxsize=1)
def get_gemini_client() -> genai.Client:
    """Return a cached Gemini API client configured from GEMINI_API_KEY."""
    load_dotenv()
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ValueError("GEMINI_API_KEY is not set in the environment or .env file.")
    return genai.Client(api_key=api_key)


def generate_text(prompt: str, model: str = DEFAULT_GEMINI_MODEL) -> str:
    """Generate a text response synchronously from Gemini."""
    client = get_gemini_client()
    response = client.models.generate_content(model=model, contents=prompt)
    return response.text or ""


async def agenerate_text(prompt: str, model: str = DEFAULT_GEMINI_MODEL) -> str:
    """Generate a text response asynchronously from Gemini."""
    client = get_gemini_client()
    response = await client.aio.models.generate_content(model=model, contents=prompt)
    return response.text or ""
