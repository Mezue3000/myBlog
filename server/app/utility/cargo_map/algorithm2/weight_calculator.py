# import dependencies
from app.cores.logging import get_logger
import logging
import math
from typing import Any





# initialize logging
logger = get_logger(__name__)



class CargoCalculationError(Exception):
    """Raised when cargo weight calculations fail."""



def calculate_volumetric_weight(
    *,
    length: float,
    width: float,
    height: float,
    pieces: int
) -> float:
    """
    Calculate cargo volumetric weight.

    Dimensions: centimetres (cm)
    Pieces: number of packages
    Result: kilograms (kg)
    """

    try:
        dimensions = (length, width, height)

        for dimension in dimensions:
            if (
                isinstance(dimension, bool)
                or not isinstance(dimension, (int, float))
                or not math.isfinite(dimension)
                or dimension <= 0
            ):
                raise ValueError(
                    "Cargo dimensions must be positive finite numbers."
                )

        if (
            isinstance(pieces, bool)
            or not isinstance(pieces, int)
            or pieces <= 0
        ):
            raise ValueError("Pieces must be a positive integer.")

        volumetric_weight = (
            (length * width * height) / 6000
        ) * pieces

        if not math.isfinite(volumetric_weight):
            raise ValueError("Calculated volumetric weight is not finite.")

        return round(volumetric_weight, 2)

    except Exception as exc:
        logger.exception("Volumetric weight calculation failed.")

        raise CargoCalculationError(
            "Unable to calculate volumetric weight."
        ) from exc






def calculate_chargeable_weight(
    *,
    actual_weight: float,
    volumetric_weight: float
) -> float:
    """
    Calculate chargeable weight.

    Chargeable weight is the greater of actual
    and volumetric weight.
    """

    try:
        weights = (actual_weight, volumetric_weight)

        for weight in weights:
            if (
                isinstance(weight, bool)
                or not isinstance(weight, (int, float))
                or not math.isfinite(weight)
                or weight < 0
            ):
                raise ValueError("Weights must be non-negative finite numbers.")

        if actual_weight <= 0:
            raise ValueError("Actual weight must be greater than zero.")

        chargeable_weight = max(actual_weight, volumetric_weight)

        return round(chargeable_weight, 2)

    except Exception as exc:
        logger.exception("Chargeable weight calculation failed.")

        raise CargoCalculationError(
            "Unable to calculate chargeable weight."
        ) from exc
