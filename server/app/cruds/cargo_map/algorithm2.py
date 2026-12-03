# import dependencies
from app.cores.logging import get_logger
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.platform.database import get_db
from app.utility.tenant.tenant_router import get_current_tenant
from app.models import Tenant
from app.schemas.cargo_map.algorithm2.algo2 import CargoCalculationRead, CargoCalculationHistory
from app.services.cargo_map.algorithm2.cargo_calculation_service import (
    calculate_cargo_request,
    get_cargo_calculation_service,
    get_cargo_calculation_history_service,
    CargoCalculationServiceError
)





# initialize logging
logger = get_logger(__name__)




router = APIRouter(prefix="/cargo-requests", tags=["Cargo Calculations"])


@router.post(
    "/{request_id}/calculations",
    response_model=CargoCalculationRead,
    status_code=status.HTTP_201_CREATED
)



async def calculate_cargo(
    request_id: UUID,
    db: AsyncSession = Depends(get_db),
    tenant: Tenant = Depends(get_current_tenant)
):
    """
    Execute ALGO 2 and persist cargo calculation results.
    """

    try:
        return await calculate_cargo_request(
            db=db,
            tenant_id=tenant.tenant_id,
            request_id=request_id
        )

    except CargoCalculationServiceError as exc:
        logger.warning(
            "Cargo calculation request failed.",
            extra={
                "request_id": request_id,
                "tenant_id": tenant.tenant_id
            },
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to calculate cargo request.",
        ) from exc





@router.get("/{request_id}/calculations/{calculation_id}", response_model=CargoCalculationRead)

async def get_cargo_calculation(
    request_id: UUID,
    calculation_id: UUID,
    db: AsyncSession = Depends(get_db),
    tenant: Tenant = Depends(get_current_tenant)
):
    """
    Retrieve a specific cargo calculation.
    """

    try:
        return await get_cargo_calculation_service(
            db=db,
            tenant_id=tenant.tenant_id,
            request_id=request_id,
            calculation_id=calculation_id
        )

    except CargoCalculationServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to retrieve cargo calculation.",
        ) from exc





@router.get("/{request_id}/calculations", response_model=CargoCalculationHistory)

async def get_cargo_calculation_history(
    request_id: UUID,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    tenant: Tenant = Depends(get_current_tenant)
):
    """
    Retrieve paginated cargo calculation history.
    """

    try:
        return await get_cargo_calculation_history_service(
            db=db,
            tenant_id=tenant.tenant_id,
            request_id=request_id,
            limit=limit,
            offset=offset
        )

    except CargoCalculationServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to retrieve cargo calculation history."
        ) from exc
