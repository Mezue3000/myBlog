# import dependencies
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, model_validator
from uuid import UUID
from datetime import datetime





# cargo dimension schema
class CargoDimensions(BaseModel):
    """Cargo dimensions expressed in centimetres."""

    model_config = ConfigDict(extra="forbid")

    length: float = Field(gt=0, allow_inf_nan=False)
    width: float = Field(gt=0, allow_inf_nan=False)
    height: float = Field(gt=0, allow_inf_nan=False)





# calculation input schema
class CargoCalculationInput(BaseModel):
    """Validated inputs required by ALGO 2."""

    model_config = ConfigDict(extra="forbid")
    
    actual_weight_kg: float = Field(gt=0, allow_inf_nan=False, strict=True)
    pieces: int = Field(gt=0, strict=True)
    dimensions: Optional[CargoDimensions] = None





class CargoCalculationOutput(BaseModel):
    """Unified ALGO 2 calculation result."""

    model_config = ConfigDict(extra="forbid")

    calculation_status: Literal["COMPLETED", "INCOMPLETE"]
    actual_weight_kg: float = Field(gt=0, allow_inf_nan=False)
    volumetric_weight_kg: Optional[float] = Field(default=None, ge=0, allow_inf_nan=False)
    chargeable_weight_kg: Optional[float] = Field(default=None, gt=0, allow_inf_nan=False)
    volume_m3: Optional[float] = Field(default=None, gt=0, allow_inf_nan=False)
    density_kg_m3: Optional[float] = Field(default=None, gt=0, allow_inf_nan=False)
    density_classification: Optional[Literal["LOW_DENSITY", "NORMAL_DENSITY"]] = None
    aircraft_category: Optional[Literal["BELLY", "FREIGHTER"]] = None
    recommended_aircraft: Optional[str] = None
    requires_freighter: Optional[bool] = None
    aircraft_selection_reason: Optional[str] = None
    missing_inputs: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_calculation_result(self):

        if self.calculation_status == "COMPLETED":

            required_results = (
                self.volumetric_weight_kg,
                self.chargeable_weight_kg,
                self.volume_m3,
                self.density_kg_m3,
                self.density_classification,
                self.aircraft_category,
                self.requires_freighter,
                self.aircraft_selection_reason
            )
            
            if any(value is None for value in required_results):
                raise ValueError("Completed calculations must contain all required calculation results.")

            if self.missing_inputs:
                raise ValueError("Completed calculations cannot have missing inputs.")

            if self.aircraft_category == "FREIGHTER":
                if not self.requires_freighter:
                    raise ValueError("Freighter category requires freighter suitability.")

                if self.recommended_aircraft is None:
                    raise ValueError("Freighter recommendation is required.")

            elif self.requires_freighter:
                raise ValueError("Belly cargo cannot require a freighter.")

        elif self.calculation_status == "INCOMPLETE":

            if not self.missing_inputs:
                raise ValueError("Incomplete calculations must identify missing inputs.")

            derived_results = (
                self.volumetric_weight_kg,
                self.chargeable_weight_kg,
                self.volume_m3,
                self.density_kg_m3,
                self.density_classification,
                self.aircraft_category,
                self.recommended_aircraft,
                self.requires_freighter,
                self.aircraft_selection_reason,
            )

            if any(value is not None for value in derived_results):
                raise ValueError("Incomplete calculations cannot contain final calculation results.")

        return self
    
    
    
    
    
# cargo calculation read schema
class CargoCalculationRead(BaseModel):
    """API representation of a persisted cargo calculation."""

    model_config = ConfigDict(from_attributes=True)

    request_id: UUID
    tenant_id: UUID

    # input snapshot
    actual_weight_kg: float
    pieces: int

    length_cm: Optional[float] = None
    width_cm: Optional[float] = None
    height_cm: Optional[float] = None

    # calculation status
    calculation_status: Literal["COMPLETED", "INCOMPLETE"]

    # weight results
    volumetric_weight_kg: Optional[float] = None
    chargeable_weight_kg: Optional[float] = None

    # volume and density
    volume_m3: Optional[float] = None
    density_kg_m3: Optional[float] = None
    density_classification: Optional[Literal["LOW_DENSITY", "NORMAL_DENSITY"]] = None
       
    # aircraft selection
    aircraft_category: Optional[Literal["BELLY", "FREIGHTER"]] = None
    recommended_aircraft: Optional[str] = None
    requires_freighter: Optional[bool] = None
    aircraft_selection_reason: Optional[str] = None

    # missing inputs
    missing_inputs: list[str] = Field(default_factory=list)

    # algorithm version
    algorithm_version: str

    # timestamp
    created_at: datetime





# cargo calculation history schema
class CargoCalculationHistory(BaseModel):
    """Paginated cargo calculation history."""

    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    items: list[CargoCalculationRead]
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    total: int = Field(ge=0)
