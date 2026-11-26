from typing import Literal

from pydantic import BaseModel


class Health(BaseModel):
    status: Literal["ok"] = "ok"


class DatabaseHealth(BaseModel):
    status: Literal["ok", "unavailable"]
