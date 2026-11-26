# import dependencies
from app.cores.logging import get_logger
from app.models import CargoMessage, CargoRequest
from sqlalchemy import select, update, or_
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Optional
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
from app.services.cargo_map.algorithm1.cargo_intake_service import CargoRequestLeaseLostError




# initialize logger
logger = get_logger(__name__)



# function to retrieve conversation history
async def get_cargo_conversation(
    *,
    tenant_id: UUID,
    request_id: UUID,
    db: AsyncSession
) -> list[CargoMessage]:

    try:
        statement = (
            select(CargoMessage)
            .where(
                CargoMessage.tenant_id == tenant_id,
                CargoMessage.request_id == request_id
            )
            .order_by(CargoMessage.sequence_number.asc())
        )

        result = await db.execute(statement)

        messages = result.scalars().all()

        logger.info(
            "Cargo conversation retrieved",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "message_count": len(messages)
            }
        )

        return list(messages)

    except Exception:
        logger.exception(
            "Failed to retrieve cargo conversation",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )

        raise
    
    
    
    

# function to persist individual messages
async def save_cargo_message(
    *,
    tenant_id: UUID,
    request_id: UUID,
    role: str,
    content: str,
    db: AsyncSession,
    idempotency_key: Optional[str] = None,
    message_metadata: Optional[dict] = None
) -> tuple[CargoMessage, bool]:

    try:

        # check for an existing message when an idempotency key is supplied
        if idempotency_key:

            statement = (
                select(CargoMessage)
                .where(
                    CargoMessage.tenant_id == tenant_id,
                    CargoMessage.request_id == request_id,
                    CargoMessage.idempotency_key == idempotency_key
                )
            )

            result = await db.execute(statement)

            existing_message = result.scalar_one_or_none()

            if existing_message:
                return existing_message

        # atomically allocate the next sequence number
        statement = (
            update(CargoRequest)
            .where(
                CargoRequest.tenant_id == tenant_id,
                CargoRequest.request_id == request_id
            )
            .values(
                next_message_sequence=(
                    CargoRequest.next_message_sequence + 1
                )
            )
            .returning(
                CargoRequest.next_message_sequence
            )
        )

        result = await db.execute(statement)
        next_sequence = result.scalar_one_or_none()

        if next_sequence is None:
            raise ValueError("Cargo request not found")

        sequence_number = next_sequence - 1

        # create the message
        message = CargoMessage(
            tenant_id=tenant_id,
            request_id=request_id,
            role=role,
            content=content,
            sequence_number=sequence_number,
            idempotency_key=idempotency_key,
            message_metadata=message_metadata or {}
        )

        # persist the message
        db.add(message)
        await db.flush()

        logger.info(
            "Cargo message saved",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "role": role,
                "sequence_number": sequence_number
            }
        )

        return message

    except Exception:

        logger.exception(
            "Failed to save cargo message",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "role": role
            }
        )

        raise
    
    
    
    

# function to prevent concurrent processing
async def acquire_request_lease(
    *,
    tenant_id: UUID,
    request_id: UUID,
    db: AsyncSession,
    lease_seconds: int = 300
) -> Optional[str]:

    try:

        now = datetime.now(timezone.utc)

        processing_token = str(uuid4())

        expires_at = now + timedelta(seconds=lease_seconds)

        statement = (
            update(CargoRequest)
            .where(
                CargoRequest.tenant_id == tenant_id,
                CargoRequest.request_id == request_id,

                or_(
                    CargoRequest.processing_token.is_(None),
                    CargoRequest.processing_expires_at <= now
                )
            )
            .values(
                processing_token=processing_token, 
                processing_started_at=now,
                processing_expires_at=expires_at
            )
            .returning(CargoRequest.request_id)
        )

        result = await db.execute(statement)
        acquired = result.scalar_one_or_none()

        if acquired is None:
            logger.warning(
                "Cargo request is already being processed",
                extra={
                    "tenant_id": tenant_id,
                    "request_id": request_id
                }
            )

            return None

        logger.info(
            "Cargo request processing lease acquired",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "lease_token": lease_seconds
            }
        )

        return lease_seconds

    except Exception:
        logger.exception(
            "Failed to acquire cargo request lease",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )

        raise





# function to release concurrency hold
async def release_request_lease(
    *,
    tenant_id: UUID,
    request_id: UUID,
    lease_token: str,
    db: AsyncSession
) -> bool:

    try:

        statement = (
            update(CargoRequest)
            .where(
                CargoRequest.tenant_id == tenant_id,
                CargoRequest.request_id == request_id,
                CargoRequest.processing_token == lease_token
            )
            .values(
                processing_token=None,
                processing_lease_expires_at=None,
                processing_started_at=None
            )
            .returning(CargoRequest.request_id)
        )

        result = await db.execute(statement)
        released = result.scalar_one_or_none()

        if released is None:
            logger.warning(
                "Cargo request lease could not be released",
                extra={
                    "tenant_id": tenant_id,
                    "request_id": request_id
                }
            )

            return False

        logger.info(
            "Cargo request processing lease released",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )

        return True

    except Exception:
        logger.exception(
            "Failed to release cargo request lease",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )

        raise





# function to verify request lease
async def verify_request_lease(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    processing_token: str
) -> CargoRequest:
    """
    Verify that the current worker still owns an active lease.

    Locks the cargo request row until the current transaction
    commits or rolls back.
    """

    try:
        now = datetime.now(timezone.utc)

        statement = (
            select(CargoRequest)
            .where(
                CargoRequest.tenant_id == tenant_id,
                CargoRequest.request_id == request_id,
                CargoRequest.processing_token == processing_token,
                CargoRequest.processing_lease_expires_at > now
            )
            .with_for_update()
        )

        result = await db.execute(statement)
        cargo_request = result.scalar_one_or_none()

        if cargo_request is None:
            logger.warning(
                "Cargo request lease verification failed",
                extra={
                    "tenant_id": tenant_id,
                    "request_id": request_id
                }
            )

            raise CargoRequestLeaseLostError("Cargo request processing lease is no longer valid.")

        return cargo_request

    except CargoRequestLeaseLostError:
        raise

    except Exception:
        logger.exception(
            "Failed to verify cargo request lease",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )
        raise





# function to get cargo message by idempotency key
async def get_cargo_message_by_idempotency_key(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    idempotency_key: str
) -> Optional[CargoMessage]:
    """
    Retrieve an existing customer message using its
    idempotency key.
    """
    
    try:
        statement = (
            select(CargoMessage)
            .where(
                CargoMessage.tenant_id == tenant_id,
                CargoMessage.request_id == request_id,
                CargoMessage.idempotency_key == idempotency_key,
                CargoMessage.role == "user"
            )
        )

        result = await db.execute(statement)
        message = result.scalar_one_or_none()

        if message:
            logger.info(
                "Existing idempotent cargo message found",
                extra={
                    "tenant_id": tenant_id,
                    "request_id": request_id,
                    "message_id": message.message_id,
                    "sequence_number": message.sequence_number
                }
            )

        return message

    except Exception:
        logger.exception(
            "Failed to retrieve idempotent cargo message",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id
            }
        )
        raise





# function to retrieve assistant message response
async def get_assistant_response_for_message(
    *,
    db: AsyncSession,
    tenant_id: UUID,
    request_id: UUID,
    customer_message: CargoMessage
) -> Optional[CargoMessage]:
    """
    Retrieve the assistant response immediately following
    a customer message.
    """

    try:
        statement = (
            select(CargoMessage)
            .where(
                CargoMessage.tenant_id == tenant_id,
                CargoMessage.request_id == request_id,
                CargoMessage.role == "assistant",
                CargoMessage.sequence_number == customer_message.sequence_number + 1
            )
        )

        result = await db.execute(statement)
        return result.scalar_one_or_none()

    except Exception:
        logger.exception(
            "Failed to retrieve assistant response",
            extra={
                "tenant_id": tenant_id,
                "request_id": request_id,
                "customer_message_id": customer_message.message_id
            }
        )
        raise
