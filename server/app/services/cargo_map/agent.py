# import dependencies
from dataclasses import dataclass
from uuid import UUID
from typing import Any, Optional
from pydantic_ai import Agent
from app.services.cargo_map.llm_models import resilient_model
from app.schemas.cargo_map.cargo_output import CargoIntakeOutput





# define agent dependency
@dataclass
class AgentDeps:

    request_id: UUID
    cargo_snapshot: dict[str, Any]

    required_fields: tuple[str, ...] = (
        "origin",
        "dest",
        "actual_weight",
        "commodity"
    )

    optional_fields: tuple[str, ...] = (
        "pieces",
        "dimensions",
        "flight_date"
    )
    
    @property
    def formatted_dimensions(self) -> Optional[str]:
        l = self.cargo_snapshot.get("length")
        w = self.cargo_snapshot.get("width")
        h = self.cargo_snapshot.get("height")
        
        if all([l, w, h]):
            return f"{l} x {w} x {h}"
        return None





# agent declaration
cargo_intake_agent = Agent(
    model=resilient_model,
    deps_type=AgentDeps,
    output_type=CargoIntakeOutput,
    retries=2
)
