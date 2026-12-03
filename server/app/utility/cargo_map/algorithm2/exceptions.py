# define exception errors
class CargoCalculationServiceError(Exception):
    """Base exception for ALGO 2 service errors."""

class CargoRequestNotFoundError(CargoCalculationServiceError):
    """Cargo request does not exist or is inaccessible."""


class CargoCalculationNotFoundError(CargoCalculationServiceError):
    """Requested calculation does not exist."""


class CargoRequestNotReadyError(CargoCalculationServiceError):
    """Cargo request has not passed ALGO 1 validation."""


class CargoCalculationInputError(CargoCalculationServiceError):
    """Cargo calculation input is invalid."""


class CargoCalculationPersistenceError(CargoCalculationServiceError):
    """Cargo calculation database operation failed."""
