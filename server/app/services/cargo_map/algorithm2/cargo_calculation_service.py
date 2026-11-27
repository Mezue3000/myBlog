# import dependencies
from app.cores.logging import get_logger
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.cargo_map.algorithm2.cargo_calculator import calculate_cargo_metrics
from app.models import CargoRequest
from app.schemas.cargo_map.algorithm2.algo2 import CargoCalculationInput, CargoCalculationOutput





# initialize logging
logger = get_logger(__name__)




class CargoCalculationServiceError(Exception):
    """Raised when cargo calculation service operations fail."""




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
            raise CargoCalculationServiceError("Cargo request was not found.")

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
                            cargo_request.height,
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
                "request_id": str(request_id),
                "tenant_id": str(tenant_id),
            },
        )

        raise CargoCalculationServiceError(
            "Unable to calculate cargo metrics."
        ) from exc
