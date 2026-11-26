# import dependencies
from app.cores.logging import get_logger
from typing import Any
from app.schemas.cargo_map.cargo_validation import CargoValidationOutput, CargoFieldIssue
import math
from server.app.services.cargo_map.algorithm1.agents import AgentDeps, cargo_validation_agent
from app.services.cargo_map.algorithm1.cargo_intake_service import CargoRequestProcessingError, CargoAgentExecutionError






# initialize logging
logger = get_logger(__name__)



# validate cargo snapshot
def validate_cargo_snapshot(
    cargo: dict[str, Any],
    required_fields: tuple[str, ...]
) -> dict[str, Any]:

    issues: list[CargoFieldIssue] = []
    missing_fields: list[str] = []

    # check required fields
    for field in required_fields:

        value = cargo.get(field)

        if value is None or (
            isinstance(value, str) and not value.strip()
        ):
            missing_fields.append(field)

    # validate origin
    origin = cargo.get("origin")

    if origin is not None and (
        not isinstance(origin, str) or not origin.strip()
    ):
        issues.append(
            CargoFieldIssue(
                field="origin",
                issue="Origin must be a non-empty string.",
                severity="error"
            )
        )

    # validate destination
    destination = cargo.get("destination")

    if destination is not None and (
        not isinstance(destination, str)
        or not destination.strip()
    ):
        issues.append(
            CargoFieldIssue(
                field="destination",
                issue="Destination must be a non-empty string.",
                severity="error"
            )
        )

    # origin and destination must differ
    if (
        isinstance(origin, str)
        and isinstance(destination, str)
        and origin.strip()
        and destination.strip()
        and origin.strip().casefold()
        == destination.strip().casefold()
    ):
        issues.append(
            CargoFieldIssue(
                field="destination",
                issue="Origin and destination cannot be identical.",
                severity="error"
            )
        )

    # validate actual weight
    weight = cargo.get("actual_weight_kg")

    if weight is not None:

        if (
            isinstance(weight, bool)
            or not isinstance(weight, (int, float))
            or not math.isfinite(weight)
            or weight <= 0
        ):
            issues.append(
                CargoFieldIssue(
                    field="actual_weight_kg",
                    issue="Actual weight must be a positive number.",
                    severity="error"
                )
            )

    # validate commodity
    commodity = cargo.get("commodity")

    if commodity is not None and (
        not isinstance(commodity, str)
        or not commodity.strip()
    ):
        issues.append(
            CargoFieldIssue(
                field="commodity",
                issue="Commodity must be a non-empty string.",
                severity="error"
            )
        )

    # validate pieces when supplied
    pieces = cargo.get("pieces")

    if pieces is not None:

        if (
            isinstance(pieces, bool)
            or not isinstance(pieces, int)
            or pieces <= 0
        ):
            issues.append(
                CargoFieldIssue(
                    field="pieces",
                    issue="Pieces must be a positive integer.",
                    severity="error"
                )
            )

    # validate dimensions when supplied
    dimensions = cargo.get("dimensions")

    if dimensions is not None:

        if not isinstance(dimensions, dict):

            issues.append(
                CargoFieldIssue(
                    field="dimensions",
                    issue="Dimensions must be an object.",
                    severity="error"
                )
            )

        else:

            dimension_fields = (
                "length",
                "width",
                "height"
            )

            supplied = [
                dimensions.get(field)
                for field in dimension_fields
            ]

            if any(value is None for value in supplied):

                issues.append(
                    CargoFieldIssue(
                        field="dimensions",
                        issue=(
                            "Length, width and height must "
                            "be provided together."
                        ),
                        severity="error"
                    )
                )

            else:

                for field, value in zip(
                    dimension_fields,
                    supplied
                ):

                    if (
                        isinstance(value, bool)
                        or not isinstance(value, (int, float))
                        or not math.isfinite(value)
                        or value <= 0
                    ):
                        issues.append(
                            CargoFieldIssue(
                                field=f"dimensions.{field}",
                                issue=(
                                    f"{field.capitalize()} "
                                    "must be a positive number."
                                ),
                                severity="error"
                            )
                        )

    # determine validation state
    has_errors = any(
        issue.severity == "error"
        for issue in issues
    )

    is_valid = not has_errors

    is_complete = not missing_fields

    ready_for_algo_2 = (
        is_valid
        and is_complete
    )

    return {
        "is_valid": is_valid,
        "is_complete": is_complete,
        "ready_for_algo_2": ready_for_algo_2,
        "missing_fields": missing_fields,
        "issues": issues
    }





# reconcile validation result
def reconcile_validation_results(
    ai_result: CargoValidationOutput,
    deterministic_result: dict
) -> CargoValidationOutput:

    # merge missing fields
    missing_fields = list(dict.fromkeys(
        deterministic_result["missing_fields"]
        + ai_result.missing_fields
    ))

    # merge issues without duplicates
    issues = []

    seen_issues = set()

    for issue in (
        deterministic_result["issues"]
        + ai_result.issues
    ):

        key = (
            issue.field,
            issue.issue,
            issue.severity
        )

        if key not in seen_issues:
            issues.append(issue)
            seen_issues.add(key)

    # python validation is authoritative
    is_valid = (
        deterministic_result["is_valid"]
        and ai_result.is_valid
    )

    is_complete = (
        deterministic_result["is_complete"]
        and not missing_fields
    )

    has_errors = any(
        issue.severity == "error"
        for issue in issues
    )

    ready_for_algo_2 = (
        is_valid
        and is_complete
        and not has_errors
    )

    # determine clarification question
    next_question = None

    if not ready_for_algo_2:

        next_question = (
            ai_result.next_question
            or "Please provide or correct the missing cargo information."
        )

    return CargoValidationOutput(
        is_valid=is_valid,
        is_complete=is_complete,
        ready_for_algo_2=ready_for_algo_2,
        missing_fields=missing_fields,
        issues=issues,
        next_question=next_question,
        validation_summary=ai_result.validation_summary
    )





# function to reconcile validation result
def reconcile_validation_results(
    *,
    ai_result: CargoValidationOutput,
    deterministic_result: dict
) -> CargoValidationOutput:
    """
    Reconcile AI-assisted validation with deterministic
    Python validation.

    Python remains authoritative for:
    - Missing required fields.
    - Objective validity.
    - Completeness.
    - Readiness for ALGO 2.

    AI contributes semantic findings.
    """

    # python owns missing fields.
    missing_fields = deterministic_result["missing_fields"]

    # start with deterministic issues.
    issues = list(deterministic_result["issues"])

    # add AI semantic findings without duplicates.
    existing_issues = {
        (issue["field"], issue["issue"], issue["severity"])
        if isinstance(issue, dict)
        else (issue.field, issue.issue, issue.severity)
        for issue in issues
    }

    for ai_issue in ai_result.issues:

        issue_key = (
            ai_issue.field,
            ai_issue.issue,
            ai_issue.severity
        )

        if issue_key not in existing_issues:

            issues.append(ai_issue)

            existing_issues.add(issue_key)

    # determine whether unresolved errors exist.
    has_errors = any(
        (
            issue["severity"]
            if isinstance(issue, dict)
            else issue.severity
        ) == "error"
        for issue in issues
    )

    # python controls readiness.
    is_valid = (
        deterministic_result["is_valid"]
        and not has_errors
    )

    is_complete = (
        deterministic_result["is_complete"]
        and not missing_fields
    )

    ready_for_algo_2 = (
        is_valid
        and is_complete
    )

    # determine the next question.
    next_question = None

    if not ready_for_algo_2:

        next_question = (
            ai_result.next_question
            or "Please clarify the cargo information that needs attention."
        )

    # build final validation result.
    return CargoValidationOutput(
        is_valid=is_valid,
        is_complete=is_complete,
        ready_for_algo_2=ready_for_algo_2,
        missing_fields=missing_fields,
        issues=issues,
        next_question=next_question,
        validation_summary=ai_result.validation_summary
    )





# function to validate cargo information
async def validate_cargo_information(
    deps: AgentDeps
) -> CargoValidationOutput:
    """
    Run deterministic and AI-assisted cargo validation.

    Python determines objective validity, completeness
    and readiness. The AI contributes semantic findings.
    """

    try:

        # deterministic validation.
        deterministic_result = validate_cargo_snapshot(
            cargo=deps.cargo_snapshot,
            required_fields=deps.required_fields
        )

        # AI semantic validation.
        ai_result = await cargo_validation_agent.run(
            request_id=deps.request_id,
            cargo_snapshot=deps.cargo_snapshot
        )

        # reconcile both results.
        final_result = reconcile_validation_results(
            ai_result=ai_result,
            deterministic_result=deterministic_result
        )

        return final_result

    except CargoAgentExecutionError:
        raise

    except Exception as exc:

        logger.exception(
            "Cargo information validation failed",
            extra={
                "request_id": deps.request_id
            }
        )

        raise CargoRequestProcessingError(
            "Cargo information validation failed."
        ) from exc
