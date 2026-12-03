# import dependencies
from app.cores.logging import get_logger
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.cargo_map.algorithm2.cargo_calculator import calculate_cargo_metrics
from app.models import CargoRequest, CargoCalculation
from app.schemas.cargo_map.algorithm2.algo2 import CargoCalculationInput, CargoCalculationOutput, CargoCalculationRead, CargoCalculationHistory
from app.services.cargo_map.algorithm2.cargo_calculation import save_cargo_calculation, get_cargo_calculation, get_cargo_calculation_history, count_cargo_calculations





# initialize logging
logger = get_logger(__name__)




class CargoCalculationServiceError(Exception):
    """Raised when cargo calculation service operations fail."""





# function to calculate cargo request
async def calculate_cargo_request(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID
) -> CargoCalculationRead:
    """
    Execute ALGO 2 for an existing validated CargoRequest.

    Responsibilities:
    1. Retrieve cargo request.
    2. Verify workflow status.
    3. Build and validate calculation input.
    4. Execute cargo calculations.
    5. Persist calculation history.
    6. Commit the transaction.
    """

    try:

        # retrieve cargo request within tenant boundary
        statement = select(CargoRequest).where(
            CargoRequest.request_id == request_id,
            CargoRequest.tenant_id == tenant_id
        )

        result = await db.execute(statement)
        cargo_request = result.scalar_one_or_none()

        if cargo_request is None:
            raise CargoCalculationServiceError("Cargo request was not found.")

        # verify ALGO 1 workflow status
        request_status = getattr(
            cargo_request.status,
            "value",
            cargo_request.status
        )

        if request_status != "VALIDATED":
            raise CargoCalculationServiceError(
                "Cargo request must be validated before "
                "ALGO 2 calculations can run."
            )

        # build calculation input from database record
        dimensions = None

        if all(
            value is not None
            for value in (
                cargo_request.length,
                cargo_request.width,
                cargo_request.height
            )
        ):
            dimensions = {
                "length": cargo_request.length,
                "width": cargo_request.width,
                "height": cargo_request.height
            }

        calculation_input = CargoCalculationInput.model_validate(
            {
                "actual_weight_kg": cargo_request.actual_weight,
                "pieces": cargo_request.pieces,
                "dimensions": dimensions
            }
        )

        calculation_input_data = calculation_input.model_dump()

        # execute ALGO 2 calculations
        calculation_output = calculate_cargo_metrics(cargo_snapshot=calculation_input_data)

        # persist calculation history
        calculation_record = await save_cargo_calculation(
            db=db,
            tenant_id=tenant_id,
            request_id=request_id,
            calculation_input=calculation_input_data,
            calculation_output=calculation_output
        )

        # commit transaction
        calculation_read = CargoCalculationRead.model_validate(calculation_record)

        await db.commit()

        return calculation_read

    except CargoCalculationServiceError:
        await db.rollback()
        raise

    except Exception as exc:
        await db.rollback()
        logger.exception(
            "ALGO 2 cargo calculation service failed.",
            extra={
                "request_id": request_id,
                "tenant_id": tenant_id
            },
        )

        raise CargoCalculationServiceError(
            "Unable to calculate cargo request."
        ) from exc






# cargo calculation orchestration service layer
async def get_cargo_calculation_service(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    calculation_id: UUID
) -> CargoCalculation:
    """
    Retrieve one calculation for a tenant-owned cargo request.
    """

    try:
        # 1. Verify cargo request ownership.
        statement = select(CargoRequest).where(
            CargoRequest.request_id == request_id,
            CargoRequest.tenant_id == tenant_id
        )

        result = await db.execute(statement)
        cargo_request = result.scalar_one_or_none()

        if cargo_request is None:
            raise CargoCalculationServiceError("Cargo request was not found.")

        # retrieve the requested calculation.
        calculation = await get_cargo_calculation(
            db=db,
            tenant_id=tenant_id,
            request_id=request_id,
            calculation_id=calculation_id
        )

        if calculation is None:
            raise CargoCalculationServiceError("Cargo calculation was not found.")

        return calculation

    except CargoCalculationServiceError:
        raise

    except Exception as exc:
        logger.exception(
            "Failed to retrieve cargo calculation.",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "calculation_id": calculation_id,
            },
        )

        raise CargoCalculationServiceError(
            "Unable to retrieve cargo calculation."
        ) from exc
        
        
        
        
        
# cargo history orchestration service layer
async def get_cargo_calculation_history_service(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    limit: int = 20,
    offset: int = 0
) -> CargoCalculationHistory:
    """Retrieve paginated calculation history."""

    try:
        statement = select(CargoRequest).where(
            CargoRequest.request_id == request_id,
            CargoRequest.tenant_id == tenant_id
        )

        result = await db.execute(statement)
        cargo_request = result.scalar_one_or_none()

        if cargo_request is None:
            raise CargoCalculationServiceError("Cargo request was not found.")

        calculations = await get_cargo_calculation_history(
            db=db,
            tenant_id=tenant_id,
            request_id=request_id,
            limit=limit,
            offset=offset
        )

        total = await count_cargo_calculations(
            db=db,
            tenant_id=tenant_id,
            request_id=request_id
        )

        return CargoCalculationHistory(
            request_id=request_id,
            items=[
                CargoCalculationRead.model_validate(calculation)
                for calculation in calculations
            ],
            limit=limit,
            offset=offset,
            total=total
        )

    except CargoCalculationServiceError:
        raise

    except Exception as exc:
        logger.exception("Failed to retrieve cargo calculation history.")

        raise CargoCalculationServiceError(
            "Unable to retrieve cargo calculation history."
        ) from exc
