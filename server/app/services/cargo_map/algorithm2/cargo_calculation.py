# import dependencies
from app.cores.logging import get_logger
from uuid import UUID
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.cargo_map.algorithm2.cargo_calculator import calculate_cargo_metrics
from app.models import CargoRequest, CargoCalculation
from app.schemas.cargo_map.algorithm2.algo2 import CargoCalculationInput, CargoCalculationOutput
from typing import Optional
from pydantic import ValidationError
from app.utility.cargo_map.algorithm2.exceptions import (
    CargoCalculationServiceError,
    CargoRequestNotFoundError,
    CargoCalculationNotFoundError,
    CargoRequestNotReadyError,
    CargoCalculationInputError,
    CargoCalculationPersistenceError
)





# initialize logging
logger = get_logger(__name__)



async def calculate_cargo_request(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID
) -> CargoCalculationOutput:
    """
    Calculate cargo metrics for an existing CargoRequest.

    The service retrieves cargo data from the database,
    performs ALGO 2 calculations, and persists the
    calculated weight and volume values.
    """

    try:
        # retrieve the cargo request within the tenant.
        statement = select(CargoRequest).where(
            CargoRequest.request_id == request_id,
            CargoRequest.tenant_id == tenant_id
        )

        result = await db.execute(statement)
        cargo_request = result.scalar_one_or_none()

        if cargo_request is None:
            raise CargoRequestNotFoundError("Cargo request was not found.")

        # build and validate the calculation input.
        calculation_input = CargoCalculationInput.model_validate(
            {
                "actual_weight_kg": cargo_request.actual_weight,
                "pieces": cargo_request.pieces,
                "dimensions": (
                    {
                        "length": cargo_request.length,
                        "width": cargo_request.width,
                        "height": cargo_request.height,
                    }
                    if all(
                        value is not None
                        for value in (
                            cargo_request.length,
                            cargo_request.width,
                            cargo_request.height
                        )
                    )
                    else None
                ),
            }
        )

        # run ALGO 2 calculations.
        calculation_result = calculate_cargo_metrics(
            cargo_snapshot=calculation_input.model_dump()
        )

        # validate the calculation output.
        calculation_output = CargoCalculationOutput.model_validate(calculation_result)

        # persist results when calculations are complete.
        if calculation_output.calculation_status == "COMPLETED":
            cargo_request.volumetric_weight = calculation_output.volumetric_weight_kg
            cargo_request.chargeable_weight = calculation_output.chargeable_weight_kg
            cargo_request.estimated_volume_m3 = calculation_output.volume_m3

        else:
            # clear potentially stale results if dimensions
            # are unavailable and calculation is incomplete.
            cargo_request.volumetric_weight = None
            cargo_request.chargeable_weight = None
            cargo_request.estimated_volume_m3 = None

        # persist changes.
        await db.flush()
        await db.commit()

        logger.info(
            "Cargo calculation service completed.",
            extra={
                "request_id": request_id,
                "tenant_id": tenant_id,
                "calculation_status": calculation_output.calculation_status
            },
        )

        return calculation_output

    except CargoCalculationServiceError:
        await db.rollback()
        raise

    except Exception as exc:
        await db.rollback()

        logger.exception(
            "Cargo calculation service failed.",
            extra={
                "request_id": request_id,
                "tenant_id": tenant_id,
            },
        )

        raise CargoCalculationServiceError(
            "Unable to calculate cargo metrics."
        ) from exc





# define cargo error
class CargoCalculationPersistenceError(Exception):
    """Raised when cargo calculation persistence fails."""



# function to save cargo calculation
async def save_cargo_calculation(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    calculation_input: dict,
    calculation_output: CargoCalculationOutput,
) -> CargoCalculation:
    """
    Persist one ALGO 2 calculation result.

    This function does not commit or roll back.
    Transaction ownership belongs to the service.
    """

    try:
        dimensions = calculation_input.get("dimensions")

        calculation = CargoCalculation(
            tenant_id=tenant_id,
            request_id=request_id,

            # Input snapshot
            actual_weight_kg=calculation_input["actual_weight_kg"],
            pieces=calculation_input["pieces"],

            length_cm=(
                dimensions["length"]
                if dimensions is not None
                else None
            ),

            width_cm=(
                dimensions["width"]
                if dimensions is not None
                else None
            ),

            height_cm=(
                dimensions["height"]
                if dimensions is not None
                else None
            ),

            # calculation output
            calculation_status=calculation_output.calculation_status,
            volumetric_weight_kg=calculation_output.volumetric_weight_kg,
            chargeable_weight_kg=calculation_output.chargeable_weight_kg,
            volume_m3=calculation_output.volume_m3,
            density_kg_m3=calculation_output.density_kg_m3,
            density_classification=calculation_output.density_classification,

            # Aircraft selection
            aircraft_category=calculation_output.aircraft_category,
            recommended_aircraft=calculation_output.recommended_aircraft,
            requires_freighter=calculation_output.requires_freighter,
            aircraft_selection_reason=calculation_output.aircraft_selection_reason,

            # missing inputs
            missing_inputs=calculation_output.missing_inputs,
            algorithm_version="algo2_v1"
        )

        db.add(calculation)
        await db.flush()

        logger.info(
            "Cargo calculation persisted.",
            extra={
                "calculation_id": str(calculation.id),
                "request_id": request_id,
                "tenant_id": tenant_id,
                "calculation_status": calculation.calculation_status,
            },
        )

        return calculation

    except Exception as exc:
        logger.exception(
            "Failed to persist cargo calculation.",
            extra={
                "request_id": request_id,
                "tenant_id": tenant_id
            },
        )

        raise CargoCalculationPersistenceError(
            "Unable to save cargo calculation."
        ) from exc






class CargoCalculationPersistenceError(Exception):
    """Raised when cargo calculation persistence fails."""





# function to retrieve one specific cargo-request calculation
async def get_cargo_calculation(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    calculation_id: UUID,
) -> Optional[CargoCalculation]:
    """
    Retrieve one calculation belonging to a specific
    tenant and cargo request.
    """

    try:
        statement = select(CargoCalculation).where(
            CargoCalculation.calculation_id == calculation_id,
            CargoCalculation.request_id == request_id,
            CargoCalculation.tenant_id == tenant_id,
        )

        result = await db.execute(statement)
        return result.scalar_one_or_none()

    except Exception as exc:
        logger.exception(
            "Failed to retrieve cargo calculation.",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "calculation_id": calculation_id,
            },
        )

        raise CargoCalculationPersistenceError(
            "Unable to retrieve cargo calculation."
        ) from exc





# function to retrieve all calculations belonging to a cargo request.
async def get_cargo_calculation_history(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    limit: int = 20,
    offset: int = 0
) -> list[CargoCalculation]:
    """
    Retrieve calculation history for a cargo request.

    Results are ordered newest first.
    Supports pagination.
    """

    try:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise ValueError("Limit must be an integer between 1 and 100.")

        if (
            isinstance(offset, bool)
            or not isinstance(offset, int)
            or offset < 0
        ):
            raise ValueError(
                "Offset must be a non-negative integer."
            )

        statement = (
            select(CargoCalculation)
            .where(
                CargoCalculation.tenant_id == tenant_id,
                CargoCalculation.request_id == request_id,
            )
            .order_by(
                CargoCalculation.created_at.desc(),
                CargoCalculation.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        )

        result = await db.execute(statement)
        return list(result.scalars().all())

    except Exception as exc:
        logger.exception(
            "Failed to retrieve cargo calculation history.",
            extra={
                "tenant_id": str(tenant_id),
                "request_id": str(request_id),
            },
        )

        raise CargoCalculationPersistenceError(
            "Unable to retrieve cargo calculation history."
        ) from exc





# function to count cargo calculations
async def count_cargo_calculations(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID
) -> int:
    """Count calculations belonging to a cargo request."""

    try:
        statement = (
            select(func.count())
            .select_from(CargoCalculation)
            .where(
                CargoCalculation.tenant_id == tenant_id,
                CargoCalculation.request_id == request_id
            )
        )

        result = await db.execute(statement)
        return result.scalar_one()

    except Exception as exc:
        logger.exception(
            "Failed to count cargo calculations.",
            extra={
                "tenant_id": str(tenant_id),
                "request_id": str(request_id)
            },
        )

        raise CargoCalculationPersistenceError(
            "Unable to count cargo calculations."
        ) from exc
