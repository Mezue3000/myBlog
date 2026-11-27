# import dependencies
from app.cores.logging import get_logger
import math
from typing import Literal





# initialize logging
logger = get_logger(__name__)



LOW_DENSITY_THRESHOLD = 167.0

DensityClassification = Literal["LOW_DENSITY", "NORMAL_DENSITY"]

def CargoCalculationError(Exception):
    pass




# function to calculate volume
def calculate_volume_m3(
    *,
    length: float,
    width: float,
    height: float,
    pieces: int
) -> float:
    """
    Calculate total cargo volume.

    Dimensions: centimetres (cm)
    Pieces: number of packages
    Result: cubic metres (m3)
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
                raise ValueError("Dimensions must be positive finite numbers.")

        if (
            isinstance(pieces, bool)
            or not isinstance(pieces, int)
            or pieces <= 0
        ):
            raise ValueError("Pieces must be a positive integer.")

        volume_m3 = length * width * height * pieces / 1_000_000

        if not math.isfinite(volume_m3) or volume_m3 <= 0:
            raise ValueError("Calculated volume is invalid.")

        return round(volume_m3, 4)

    except Exception as exc:
        logger.exception("Cargo volume calculation failed.")

        raise CargoCalculationError(
            "Unable to calculate cargo volume."
        ) from exc






# function to calculate density
def calculate_density(
    *,
    actual_weight: float,
    volume_m3: float
) -> float:
    """
    Calculate cargo density.

    Density = actual weight / total volume.

    Weight: kilograms (kg)
    Volume: cubic metres (m3)
    Result: kg/m3
    """

    try:
        if (
            isinstance(actual_weight, bool)
            or not isinstance(actual_weight, (int, float))
            or not math.isfinite(actual_weight)
            or actual_weight <= 0
        ):
            raise ValueError("Actual weight must be a positive finite number.")

        if (
            isinstance(volume_m3, bool)
            or not isinstance(volume_m3, (int, float))
            or not math.isfinite(volume_m3)
            or volume_m3 <= 0
        ):
            raise ValueError("Volume must be a positive finite number.")

        density = actual_weight / volume_m3

        if not math.isfinite(density):
            raise ValueError("Calculated density is invalid.")

        return round(density, 2)

    except Exception as exc:
        logger.exception("Cargo density calculation failed.")

        raise CargoCalculationError(
            "Unable to calculate cargo density."
        ) from exc






# density classification function
def classify_density(
    *,
    density: float
) -> DensityClassification:
    """
    Classify cargo density.

    Below 167 kg/m3: LOW_DENSITY
    167 kg/m3 or above: NORMAL_DENSITY
    """

    try:
        if (
            isinstance(density, bool)
            or not isinstance(density, (int, float))
            or not math.isfinite(density)
            or density < 0
        ):
            raise ValueError("Density must be a non-negative finite number.")

        if density < LOW_DENSITY_THRESHOLD:
            return "LOW_DENSITY"

        return "NORMAL_DENSITY"

    except Exception as exc:
        logger.exception("Density classification failed.")

        raise CargoCalculationError(
            "Unable to classify cargo density."
        ) from exc
