"""Shared runtime state (httpx AsyncClient initialized during FastAPI lifespan)."""
from __future__ import annotations

from typing import Optional

import httpx

http: Optional[httpx.AsyncClient] = None
