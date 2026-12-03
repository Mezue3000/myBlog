# import dependencies
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field





# airline candidate schema
class AirlineCandidate(BaseModel):
    
    model_config = ConfigDict(extra="forbid")

    airline_code: str = Field(min_length=2, max_length=10)
    dg_certified: bool = False




# compliance filter input schema
class ComplianceFilterInput(BaseModel):
    
    model_config = ConfigDict(extra="forbid")

    origin: str = Field(min_length=3, max_length=3)
    destination: str = Field(min_length=3, max_length=3)
    commodity: str = Field(min_length=1, max_length=100)
    has_special_license: bool = False
    airlines: list[AirlineCandidate] = Field(default_factory=list)
    sanctions_list: list[str] = Field(default_factory=list)
    banned_list: list[str] = Field(default_factory=list)





# removed airline schema
class RemovedAirline(BaseModel):
    
    model_config = ConfigDict(extra="forbid")

    airline_code: str
    reason: str





# compliance filter output schema
class ComplianceFilterOutput(BaseModel):
    
    model_config = ConfigDict(extra="forbid")

    is_compliant: bool
    filtered_airlines: list[AirlineCandidate] = Field(default_factory=list)
    rejection_reasons: list[str] = Field(default_factory=list)
    removed_airlines: list[RemovedAirline] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)
