# import dependencies
from app.cores.logging import get_logger
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import Optional
from server.app.utility.cargo_map.algorithm1.commodity_density import COMMODITY_DENSITY





# instantiate logging
logger = get_logger(__name__)





VOLUMETRIC_DIVISOR = Decimal("6000")
CUBIC_CM_PER_CUBIC_METER = Decimal("1000000")


@dataclass
class CargoWeightResult:
    actual_weight: Decimal
    volumetric_weight: Decimal
    chargeable_weight: Decimal

    has_dims: bool
    is_estimated: bool
    needs_dims_confirmation: bool

    estimated_density: Optional[Decimal] = None





# fuction to convert input to decimal
def to_decimal(value) -> Decimal:
    """
    Safely convert numerical input to Decimal.
    """

    try:
        return Decimal(str(value))
    except Exception as exc:
        raise ValueError(
            f"Invalid numerical value: {value}"
        ) from exc






# function to round weight
def round_weight(value: Decimal) -> Decimal:
    """
    Round weight to two decimal places.
    """

    return value.quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP,
    )





# function to get commodity density
def get_commodity_density(
    commodity: Optional[str],
) -> tuple[str, Decimal]:
    """
    Resolve commodity density.

    Unknown commodities fall back to GEN.
    """

    if not commodity:
        return "GEN", COMMODITY_DENSITY["GEN"]

    normalized = commodity.strip().upper().replace(" ", "_")

    if normalized in COMMODITY_DENSITY:
        return normalized, COMMODITY_DENSITY[normalized]

    logger.warning(
        "Unknown commodity density; using general cargo fallback",
        extra={
            "commodity": commodity,
            "fallback": "GEN",
        },
    )

    return "GEN", COMMODITY_DENSITY["GEN"]




# fuction to calculate volumetric weight
def calculate_volumetric_weight(
    *,
    length: Decimal,
    width: Decimal,
    height: Decimal,
    pieces: int
) -> Decimal:
    """
    Calculate confirmed volumetric weight.

    Dimensions must be in centimetres.
    """

    if pieces <= 0:
        raise ValueError("Pieces must be greater than zero.")

    if any(
        dimension <= 0
        for dimension in (length, width, height)
    ):
        raise ValueError("All dimensions must be greater than zero.")

    volumetric_weight = (
        length
        * width
        * height
        / VOLUMETRIC_DIVISOR
    ) * Decimal(pieces)

    return round_weight(volumetric_weight)





# function to estimate volumetric weight
def estimate_volumetric_weight(
    *,
    actual_weight: Decimal,
    density: Decimal,
) -> Decimal:
    """
    Estimate volumetric weight from commodity density.

    Density is expressed in kg/m³.
    """

    if actual_weight <= 0:
        raise ValueError(
            "Actual weight must be greater than zero."
        )

    if density <= 0:
        raise ValueError(
            "Commodity density must be greater than zero."
        )

    estimated_volume = actual_weight / density

    estimated_volumetric_weight = (
        estimated_volume
        * CUBIC_CM_PER_CUBIC_METER
        / VOLUMETRIC_DIVISOR
    )

    return round_weight(
        estimated_volumetric_weight
    )





# cargo weight calculation
def calculate_cargo_weights(
    *,
    actual_weight,
    commodity: Optional[str],
    length=None,
    width=None,
    height=None,
    pieces: Optional[int] = None
) -> CargoWeightResult:
    """
    Calculate actual, volumetric and chargeable weight.

    If all dimensions are provided, calculate confirmed
    volumetric weight.

    If dimensions are unavailable or incomplete, estimate
    volumetric weight using commodity density.
    """

    actual_weight = to_decimal(actual_weight)

    if actual_weight <= 0:
        raise ValueError("Actual weight must be greater than zero.")

    dimensions = (length, width, height)

    has_complete_dimensions = all(
        dimension is not None
        for dimension in dimensions
    )

    # all dimensions are available.
    if has_complete_dimensions:

        if pieces is None:
            raise ValueError(
                "Piece count is required to calculate "
                "volumetric weight from package dimensions."
            )

        volumetric_weight = calculate_volumetric_weight(
            length=to_decimal(length),
            width=to_decimal(width),
            height=to_decimal(height),
            pieces=pieces
        )

        chargeable_weight = max(
            actual_weight,
            volumetric_weight
        )

        return CargoWeightResult(
            actual_weight=round_weight(actual_weight),
            volumetric_weight=volumetric_weight,
            chargeable_weight=round_weight(chargeable_weight),
            has_dims=True,
            is_estimated=False,
            needs_dims_confirmation=False
        )

    # dimensions are missing or incomplete.
    resolved_commodity, density = get_commodity_density(commodity)
    volumetric_weight = estimate_volumetric_weight(actual_weight=actual_weight, density=density)
    chargeable_weight = max(actual_weight, volumetric_weight)

    logger.info(
        "Cargo volumetric weight estimated",
        extra={
            "commodity": resolved_commodity,
            "density": str(density),
            "actual_weight": str(actual_weight),
            "volumetric_weight": str(volumetric_weight)
        },
    )

    return CargoWeightResult(
        actual_weight=round_weight(actual_weight),
        volumetric_weight=volumetric_weight,
        chargeable_weight=round_weight(chargeable_weight),
        has_dims=False,
        is_estimated=True,
        needs_dims_confirmation=True,
        estimated_density=density
    )
