# import dependencies
from app.cores.logging import get_logger
from typing import Any

from app.utility.cargo_map.algorithm2.weight_calculator import (
    calculate_volumetric_weight,
    calculate_chargeable_weight
)

from app.utility.cargo_map.algorithm2.density_calculator import (
    calculate_volume_m3,
    calculate_density,
    classify_density
)

from app.utility.cargo_map.algorithm2.aircraft_selector import select_aircraft
from app.schemas.cargo_map.algorithm2.algo2 import CargoCalculationInput, CargoCalculationOutput





# initialize logging
logger = get_logger(__name__)



# function to calculate cargo metrics
def calculate_cargo_metrics(
    *,
    cargo_snapshot: dict,
) -> CargoCalculationOutput:
    """
    Orchestrate all ALGO 2 cargo calculations.

    This function contains no database operations.
    All calculations are deterministic Python operations.
    """

    try:
        # validate calculation input.
        calculation_input = CargoCalculationInput.model_validate(cargo_snapshot)

        actual_weight = calculation_input.actual_weight_kg
        pieces = calculation_input.pieces
        dimensions = calculation_input.dimensions

        # handle unavailable dimensions.
        if dimensions is None:

            logger.info("ALGO 2 calculation incomplete: dimensions unavailable.")

            return CargoCalculationOutput(
                calculation_status="INCOMPLETE",
                actual_weight_kg=actual_weight,
                missing_inputs=["dimensions"]
            )

        length = dimensions.length
        width = dimensions.width
        height = dimensions.height

        # calculate volumetric weight.
        volumetric_weight = calculate_volumetric_weight(
            length=length,
            width=width,
            height=height,
            pieces=pieces
        )

        # 4. Calculate chargeable weight.
        chargeable_weight = calculate_chargeable_weight(
            actual_weight=actual_weight,
            volumetric_weight=volumetric_weight
        )

        # calculate total cargo volume.
        volume_m3 = calculate_volume_m3(
            length=length,
            width=width,
            height=height,
            pieces=pieces
        )

        # calculate density.
        density = calculate_density(actual_weight=actual_weight, volume_m3=volume_m3)

        # classify cargo density.
        density_classification = classify_density(density=density)

        # determine aircraft suitability.
        aircraft_result = select_aircraft(chargeable_weight=chargeable_weight)

        # build validated calculation output.
        calculation_output = CargoCalculationOutput(
            calculation_status="COMPLETED",
            actual_weight_kg=actual_weight,
            volumetric_weight_kg=volumetric_weight,
            chargeable_weight_kg=chargeable_weight,
            volume_m3=volume_m3,
            density_kg_m3=density,
            density_classification=density_classification,
            aircraft_category=aircraft_result["aircraft_category"],
            recommended_aircraft=aircraft_result["recommended_aircraft"],
            requires_freighter=aircraft_result["requires_freighter"],
            aircraft_selection_reason=aircraft_result["reason"],
            missing_inputs=[]
        )

        logger.info(
            "ALGO 2 cargo calculations completed.",
            extra={
                "actual_weight_kg": actual_weight,
                "volumetric_weight_kg": volumetric_weight,
                "chargeable_weight_kg": chargeable_weight,
                "density_kg_m3": density,
                "density_classification": density_classification,
                "aircraft_category": aircraft_result["aircraft_category"]
            },
        )

        return calculation_output

    except Exception:
        logger.exception("ALGO 2 cargo calculation orchestration failed.")
        raise
