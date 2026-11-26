# import dependencies
from dataclasses import dataclass
from uuid import UUID
from typing import Any, Optional
from pydantic_ai import Agent
from server.app.services.cargo_map.algorithm1.cargo_models import resilient_model
from app.schemas.cargo_map.cargo_output import CargoIntakeOutput
from server.app.utility.cargo_map.algorithm1.prompts import INTAKE_INSTRUCTIONS, CARGO_VALIDATION_INSTRUCTIONS
from server.app.services.cargo_map.algorithm1.guardrails import build_cargo_guardrails
from app.schemas.cargo_map.cargo_validation import CargoValidationOutput





# define agent dependency
@dataclass
class AgentDeps:

    request_id: UUID
    cargo_snapshot: dict[str, Any]

    required_fields: tuple[str, ...] = (
        "origin",
        "destination",
        "actual_weight_kg",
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





# cargo intake agent function
def create_cargo_intake_agent(step_store):

    cargo_intake_agent = Agent(
        model=resilient_model,
        deps_type=AgentDeps,
        output_type=CargoIntakeOutput,
        instructions=INTAKE_INSTRUCTIONS,
        retries=2,
        capabilities=build_cargo_guardrails(step_store)
    )

    return cargo_intake_agent




# cargo validation agent
cargo_validation_agent = Agent(
    model=resilient_model,
    deps_type=AgentDeps,
    output_type=CargoValidationOutput,
    instructions=CARGO_VALIDATION_INSTRUCTIONS
)
