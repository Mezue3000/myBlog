# import dependencies
from typing import Literal, Optional
from pydantic import BaseModel, Field, ConfigDict





class CargoFieldIssue(BaseModel):

    model_config = ConfigDict(extra="forbid")

    field: str
    issue: str
    severity: Literal["error", "warning"]
    
    
    
# cargo validation output schema
class CargoValidationOutput(BaseModel):

    model_config = ConfigDict(extra="forbid")

    is_valid: bool = Field(
        description=(
            "Whether all supplied cargo information "
            "passes validation."
        )
    )

    is_complete: bool = Field(
        description=(
            "Whether all required cargo information "
            "has been provided."
        )
    )

    ready_for_algo_2: bool = Field(
        description=(
            "Whether the cargo request is sufficiently "
            "valid and complete to proceed to ALGO 2."
        )
    )

    missing_fields: list[str] = Field(
        default_factory=list,
        description=(
            "Required cargo fields that have not "
            "been provided."
        )
    )

    issues: list[CargoFieldIssue] = Field(
        default_factory=list,
        description=(
            "Validation errors and warnings "
            "identified in the cargo information."
        )
    )

    next_question: Optional[str] = Field(
        default=None,
        description=(
            "A concise question asking the customer "
            "to correct or provide missing information."
        )
    )

    validation_summary: str = Field(
        description=("A concise explanation of the validation result.")
    )
