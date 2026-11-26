# import dependencies
from pydantic import BaseModel, ConfigDict, Field
from typing import Optional, Literal, Any
from uuid import UUID
from datetime import datetime





# cargo message request schema
class CargoMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: Optional[UUID] = None
    message: str = Field(min_length=1, max_length=4000)





# response schema
class CargoMessageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    message: str
    status: str
    intake_status: str
    validation: Optional[dict[str, Any]] = None





# cargo message read schema
class CargoMessageRead(BaseModel):

    model_config = ConfigDict(from_attributes=True)
    
    message_id: int
    request_id: UUID
    role: Literal["user", "assistant"]
    message: str
    sequence_number: int
    message_metadata: Optional[dict] = None
    created_at: datetime





# cargo message update schema
class CargoMessageUpdate(BaseModel):

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=4000)
