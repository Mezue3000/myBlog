# import dependencies
from app.cores.logging import get_logger
import math
from typing import Literal
from app.utility.cargo_map.algorithm2 import CargoCalculationError




logger = get_logger(__name__)



FREIGHTER_THRESHOLD_KG = 5000.0

AircraftCategory = Literal["BELLY", "FREIGHTER"]


# function to select aircraft
def select_aircraft(
    *,
    chargeable_weight: float
) -> dict:

    """
    Determine aircraft category based on chargeable weight.

    <= 5000 kg: Belly cargo suitable.
    > 5000 kg: Freighter required (B77F).
    """

    try:
        if (
            isinstance(chargeable_weight, bool)
            or not isinstance(chargeable_weight, (int, float))
            or not math.isfinite(chargeable_weight)
            or chargeable_weight <= 0
        ):
            raise ValueError(
                "Chargeable weight must be a positive finite number."
            )

        if chargeable_weight > FREIGHTER_THRESHOLD_KG:

            return {
                "aircraft_category": "FREIGHTER",
                "recommended_aircraft": "B77F",
                "requires_freighter": True,
                "reason": (
                    "Chargeable weight exceeds the 5000 kg "
                    "belly cargo threshold."
                )
            }

        return {
            "aircraft_category": "BELLY",
            "recommended_aircraft": None,
            "requires_freighter": False,
            "reason": (
                "Chargeable weight is within the "
                "5000 kg belly cargo threshold."
            )
        }

    except Exception as exc:

        logger.exception(
            "Aircraft selection failed."
        )

        raise CargoCalculationError(
            "Unable to determine aircraft suitability."
        ) from exc
