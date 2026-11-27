# import dependencies
from app.cores.logging import get_logger
from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.platform.database import get_db
from app.models import Tenant
from app.utility.tenant.tenant_router import get_current_tenant
from server.app.schemas.cargo_map.algorithm1.cargo_message import CargoMessageRequest, CargoMessageResponse
from app.services.cargo_map.algorithm1.cargo_intake_service import (
    CargoRequestNotFoundError,
    CargoRequestBusyError,
    CargoRequestProcessingError,
    CargoAgentExecutionError,
    CargoRequestLeaseLostError,
    process_cargo_message
)





# initialize logging
logger = get_logger(__name__)




router = APIRouter(prefix="/cargo_map", tags=["Cargo_intake"])


@router.post(
    "/requests/messages",
    response_model=CargoMessageResponse,
    status_code=status.HTTP_200_OK
)
async def submit_cargo_message(
    payload: CargoMessageRequest,
    db: AsyncSession = Depends(get_db),
    tenant: Tenant = Depends(get_current_tenant),
    idempotency_key: str = Header(
        ...,
        alias="X-Idempotency-Key",
        min_length=1,
        max_length=100
    )
):
    try:

        result = await process_cargo_message(
            db=db,
            tenant_id=tenant.tenant_id,
            request_id=payload.request_id,
            user_message=payload.message,
            idempotency_key=idempotency_key
        )

        return CargoMessageResponse(**result)

    except CargoRequestNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cargo request not found."
        )

    except (CargoRequestBusyError,  CargoRequestLeaseLostError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cargo request is currently being processed. Please retry."
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc)
        )

    except CargoAgentExecutionError:
        logger.exception(
            "Cargo AI agent execution failed",
            extra={"tenant_id": tenant.tenant_id}
        )

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Cargo processing service is temporarily unavailable."
        )

    except CargoRequestProcessingError:
        logger.exception(
            "Cargo request processing failed",
            extra={"tenant_id": tenant.tenant_id}
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to process cargo request."
        )

    except Exception:
        logger.exception(
            "Unexpected cargo endpoint error",
            extra={"tenant_id": tenant.tenant_id}
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred."
        )
