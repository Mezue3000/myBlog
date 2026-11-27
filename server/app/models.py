# import dependencies
from sqlmodel import SQLModel, Field, Relationship, func, Index, JSON, Text
from typing import Optional, Dict, Any
from datetime import datetime, timezone, timedelta, date
from uuid import UUID
from sqlalchemy.orm import Mapped
import sqlalchemy as sa, future_uuid
from sqlalchemy import ForeignKey, UniqueConstraint, ForeignKeyConstraint, CheckConstraint
from decimal import Decimal





# create link table(m-m relationship) 
class RolePermission(SQLModel, table=True):
    __tablename__ = "role_permissions"

    role_id: int = Field(foreign_key="roles.role_id", primary_key=True)
    permission_id: int = Field(foreign_key="permissions.permission_id", primary_key=True)





# create role model
class Role(SQLModel, table=True):
    __tablename__ = "roles"

    role_id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(unique=True, max_length=50)

    # create relationships
    users: list["User"] = Relationship(back_populates="role")
    permissions: list["Permission"] = Relationship(back_populates="roles", link_model=RolePermission)





# create permission model
class Permission(SQLModel, table=True):
    __tablename__ = "permissions"

    permission_id: Optional[int] = Field(default=None, primary_key=True)
    code: str = Field(index=True, unique=True, max_length=100)
    description: Optional[str] = Field(default=None, max_length=255)
    
    # create relationship
    roles: list[Role] = Relationship(back_populates="permissions", link_model=RolePermission)





# tenant-scoped auto-marker mixin
class TenantScopedMixin:
    tenant_id: UUID = Field(foreign_key="tenants.tenant_id", index=True, nullable=False)


 


# create user model(global-identifier) 
class User(SQLModel, table=True):
    __tablename__ = "users"
    
    user_id: Optional[int] = Field(default=None, primary_key=True) 
    username: str = Field(max_length=55, nullable=False, unique=True, index=True)
    email: str = Field(max_length=75, nullable=False, unique=True, index=True)
    password_hash: str = Field(max_length=255, nullable=True)
    is_active: bool = Field(default=True, sa_column_kwargs={"server_default": sa.true()}, nullable=False)
    is_deleted: bool = Field(default=False, sa_column_kwargs={"server_default": sa.false()}, nullable=False)
    deleted_at: Optional[datetime] = Field(default=None, nullable=True)
    provider: str = Field(default="local", max_length=20, nullable=True)
    provider_id: Optional[str] = Field(default=None, max_length=255)
    created_at: datetime = Field(
        default_factory=lambda:datetime.now(timezone.utc), 
        sa_column_kwargs={"server_default": func.now()},
        nullable=False
    )
    
    updated_at: datetime = Field(sa_column_kwargs={"onupdate":func.now()}, nullable=True)
    
    # add foreign keys
    role_id: Optional[int] = Field(foreign_key="roles.role_id", index=True, nullable=False)
    active_tenant_id: Optional[UUID] = Field(
        default=None,
        sa_column=sa.Column(
            sa.ForeignKey(
                "tenants.tenant_id", 
                 name="fk_user_active_tenant", 
                 use_alter=True
            ),
            nullable=True,
            index=True
    )   )

    # create relationships
    role: Optional[Role] = Relationship(back_populates="users")
    
    tenant_memberships: list["TenantMembership"] = Relationship(
        back_populates="user",
        sa_relationship_kwargs={"foreign_keys": "[TenantMembership.user_id]"}
    ) 
    
    owned_tenants: list["Tenant"] = Relationship(
        back_populates="owner",
        sa_relationship_kwargs={"foreign_keys": "[Tenant.owner_id]"}
    )
    
    deleted_tenants: list["Tenant"] = Relationship(
        back_populates="deleted_by_user",
        sa_relationship_kwargs={"foreign_keys": "[Tenant.deleted_by]"}
    )

    active_tenant: Optional["Tenant"] = Relationship(
        sa_relationship_kwargs={"foreign_keys": "[User.active_tenant_id]"}
    )
    
    # actions, this user performed
    performed_actions: list["AuditLog"] = Relationship(
        back_populates="actor",
        sa_relationship_kwargs={"foreign_keys": "[AuditLog.actor_id]"}
    )

    # actions, where this user was the target
    targeted_actions: list["AuditLog"] = Relationship(
        back_populates="target_user",
        sa_relationship_kwargs={"foreign_keys": "[AuditLog.target_user_id]"}
    )
    




# create tenant model
class Tenant(SQLModel, table=True):
    __tablename__ = "tenants"
     
    tenant_id: UUID = Field(
        default_factory=future_uuid.uuid7, 
        primary_key=True, 
        index=True, 
        nullable=False
    ) 
    
    name: str = Field(max_length=255, index=True)
    type: str = Field(default="personal", max_length=25)
    
    # add foreign keys
    owner_id: Optional[int] = Field(foreign_key="users.user_id", index=True, nullable=True)
    plan_id: int = Field(default=None, foreign_key="plans.plan_id", index=True)
    deleted_by: Optional[int] = Field(default=None, foreign_key="users.user_id")
    
    slug: str = Field(max_length=100, unique=True)
    is_active: bool = Field(default=True, sa_column_kwargs={"server_default": sa.true()}, nullable=False)
    is_deleted: bool = Field(default=False, sa_column_kwargs={"server_default": sa.false()}, nullable=False)
    deleted_at: Optional[datetime] = Field(default=None) 
    
    # stripe
    stripe_customer_id: Optional[str] = Field(default=None, max_length=255, index=True, unique=True)
    
    # credit system
    credits_remaining: int = Field(default=0, nullable=False)
    next_credits_reset_at: datetime = Field(default=None, nullable=True)
    
    created_at: datetime = Field(
        default_factory=lambda:datetime.now(timezone.utc), 
        sa_column_kwargs={"server_default": func.now()},
        nullable=False
    )
    
    updated_at: datetime = Field(sa_column_kwargs={"onupdate":func.now()}, nullable=True)
    
    # branding(tenant-dashboard)
    logo_url: Optional[str] = Field(default=None, max_length=255)
    primary_colour: str = Field(default="#1877F2", max_length=25)

    # create relationships
    owner: Optional["User"] = Relationship(
        back_populates="owned_tenants",
        sa_relationship_kwargs={
            "foreign_keys": "[Tenant.owner_id]"
        }
    )
    
    deleted_by_user: Optional["User"] = Relationship(
        back_populates="deleted_tenants",
        sa_relationship_kwargs={
            "foreign_keys": "[Tenant.deleted_by]"
        }
    )
    
    members: list["TenantMembership"] = Relationship(back_populates="tenant") 
    tenant_invitations: list["TenantInvitation"] = Relationship(back_populates="tenant")
    projects: list["ApiProject"] = Relationship(back_populates="tenant")
    plan: "Plan" = Relationship(back_populates="tenants")
    subscriptions: list["Subscription"] = Relationship(back_populates="tenant")
    credit_logs: list["CreditLog"] = Relationship(back_populates="tenant")
    billing_audits: list["BillingAudit"] = Relationship(
        back_populates="tenant",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    
    checkout_sessions: list["StripeCheckoutSession"] = Relationship(
        back_populates="tenant",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    
    audit_logs: list["AuditLog"] = Relationship(back_populates="tenant")




    
# create tenant-membership model
class TenantMembership(SQLModel, TenantScopedMixin, table=True): 
    __tablename__ = "tenant_memberships"

    membership_id: Optional[int] = Field(default=None, primary_key=True)
     
    # add foreign key
    user_id: int = Field(foreign_key="users.user_id", nullable=False, index=True)

    role: str = Field(default="member", max_length=10)
    is_active: bool = Field(default=True)
    is_deleted: bool = Field(default=False, sa_column_kwargs={"server_default": sa.false()}, nullable=False)
    deleted_at: Optional[datetime] = Field(default=None)
    deleted_by: Optional[int] = Field(default=None, foreign_key="users.user_id")
    joined_at: datetime = Field(
        default_factory=lambda:datetime.now(timezone.utc), 
        sa_column_kwargs={"server_default": func.now()},
        nullable=False
    )
    
    # create relationships  
    tenant: "Tenant" = Relationship(back_populates="members")
    user: "User" = Relationship(
        back_populates="tenant_memberships",
        sa_relationship_kwargs={"foreign_keys": "[TenantMembership.user_id]"}
    )
    
    deleted_by_user: Optional["User"] = Relationship(
        sa_relationship_kwargs={"foreign_keys": "[TenantMembership.deleted_by]"}
    )    
    
    # add unique constraint(one user per tenant)
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "user_id", name="uq_tenant_user"),
    )





# create invitation model
class TenantInvitation(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "tenant_invitations"

    invite_id: Optional[int] = Field(default=None, primary_key=True)
    
    # add foreign key
    invited_by: int = Field(foreign_key="users.user_id")
    
    email: str = Field(max_length=255, default=None, index=True)
    role: str = Field(default="member", max_length=10)
    token: str = Field(max_length=255, nullable=False, unique=True, index=True)
    is_accepted: bool = Field(default=False)
    accepted_at: datetime = Field(default=None, nullable=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(hours=48))

    # create relationships
    tenant: "Tenant" = Relationship(back_populates="tenant_invitations")
    inviter: Optional["User"] = Relationship(
        sa_relationship_kwargs={"foreign_keys": "[TenantInvitation.invited_by]"}
    )





# create api-project model
class ApiProject(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "api_projects"

    project_id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(max_length=100, nullable=False, unique=True)
    description: Optional[str] = Field(default=None, max_length=500)
    environment: str = Field(default="live", max_length=20)

    is_active: bool = Field(default=True)
    created_at: datetime = Field(
        default_factory=lambda:datetime.now(timezone.utc), 
        sa_column_kwargs={"server_default": func.now()},
        index=True,
        nullable=False
    )
    updated_at: datetime = Field(sa_column_kwargs={"onupdate":func.now()}, nullable=True)

    # create relationships
    tenant: Tenant = Relationship(back_populates="projects")
    api_keys: list["APIKey"] = Relationship(back_populates="project")
    usage_logs: list["APIUsageLog"] = Relationship(back_populates="project")
 




# create api-key model
class APIKey(SQLModel, table=True):
    __tablename__ = "api_keys"

    api_key_id: UUID = Field(default_factory=future_uuid.uuid7, primary_key=True, index=True, nullable=False) 
    
    # add foreign key
    project_id: int = Field(foreign_key="api_projects.project_id", nullable=False, index=True)
    
    key_hash: str = Field(max_length=255, nullable=False, unique=True)
    key_prefix: str = Field(max_length=30, nullable=False)
    name: str = Field(max_length=100, nullable=False)
    is_revoked: bool = Field(default=False)
    revoked_by: Optional[int] = Field(default=None, foreign_key="users.user_id", index=True)
    created_at: datetime = Field(
        default_factory=lambda:datetime.now(timezone.utc), 
        sa_column_kwargs={"server_default": func.now()},
        nullable=False
    )

    expires_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(days=30))
    last_used_at: Optional[datetime] = Field(default=None)

    # create relationships
    project: ApiProject = Relationship(back_populates="api_keys")
    revoked_by_user: Optional["User"] = Relationship(
        sa_relationship_kwargs={"foreign_keys": "[APIKey.revoked_by]"}
    )    
    usage_logs: list["APIUsageLog"] = Relationship(back_populates="api_key")
    
    # __table_args__ = (
    #     Index("ix_apikey_hash", "key_hash", postgresql_using="hash")
    # )






# create api-usage-log model
class APIUsageLog(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "api_usage_logs"

    log_id: Optional[int] = Field(default=None, primary_key=True)
    
    # add foreign keys
    api_key_id: Optional[UUID] = Field(default=None, foreign_key="api_keys.api_key_id", index=True)
    project_id: int = Field(foreign_key="api_projects.project_id", index=True, nullable=False)

    endpoint: Optional[str] = Field(max_length=255)
    method: str = Field(max_length=10)
    status_code: Optional[int] 
    response_time_ms: int = Field(default=0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc)) 
    
    # create relationships
    project: ApiProject = Relationship(back_populates="usage_logs")
    api_key: APIKey = Relationship(back_populates="usage_logs")
    

    
    
#  create plan model
class Plan(SQLModel, table=True):
    __tablename__ = "plans"
    
    plan_id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(max_length=25, nullable=False)
    billing_interval: str = Field(max_length=15)
    tenant_type: str = Field(max_length=25, nullable=False)
    amount: Decimal = Field(default=Decimal("0.00"))
    credits: int = Field(default=0)
    currency: str = Field(max_length=9, default="usd")
    features: Dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    stripe_price_id: str = Field(max_length=255, nullable=False, unique=True, index=True)
    description: Optional[str] = Field(max_length=255)
    is_active: bool = Field(default=True)
    
    # create relationships
    subscriptions: list["Subscription"] = Relationship(back_populates="plan") 
    tenants: list["Tenant"] = Relationship(back_populates="plan")
    
    
    
    
# create subscription model 
class Subscription(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "subscriptions"

    subscription_id: Optional[int] = Field(default=None, primary_key=True)
    
    # add foreign keys
    plan_id: int = Field(foreign_key="plans.plan_id", index=True)
    
    # stripe
    stripe_subscription_id: str = Field(max_length=255, unique=True, nullable=False, index=True)
    stripe_customer_id: str = Field(max_length=255, nullable=False, index=True)
    
    status: str = Field(default="active", max_length=20)
    current_period_start: Optional[datetime] = Field(default=None)
    current_period_end: Optional[datetime] = Field(default=None)
    
    cancel_at_period_end: bool = Field(default=False)
    cancelled_at: Optional[datetime] = Field(default=None)
    
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True) 
    updated_at: datetime = Field(sa_column_kwargs={"onupdate":func.now()}, nullable=True) 

    # create relationships
    plan: Optional[Plan] = Relationship(back_populates="subscriptions")   
    tenant: Optional[Tenant] = Relationship(back_populates="subscriptions")   
    
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", name="uq_tenant_id_single"),
    )

    
    
    

# create stripe webhook idempotency-model
class WebhookEvent(SQLModel, table=True):
    __tablename__ = "stripe_webhook_events"
    
    stripe_event_id: str = Field(max_length=255, primary_key=True, unique=True)
    event_type: str = Field(max_length=100, nullable=False)
    payload: str = Field(
        sa_column=sa.Column(Text, nullable=False)
    )
    processed: bool = Field(default=False, nullable=False)
    processed_at: Optional[datetime] = Field(default=None, nullable=True)
    processing_error: Optional[str] = Field(default=None, max_length=1000)
    retry_count: int = Field(default=0, nullable=False)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc)) 


    
    

# create billing audit-log model
class BillingAudit(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "billing_audits"

    billing_id: Optional[int] = Field(default=None, primary_key=True)
    
    event_type: str = Field(max_length=100)
    stripe_event_id: str = Field(max_length=255, index=True, unique=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # create relationship
    tenant: "Tenant" = Relationship(back_populates="billing_audits")





# create stripe checkout tracking model
class StripeCheckoutSession(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "stripe_checkout_sessions"

    checkout_id: Optional[int] = Field(default=None, primary_key=True)
    stripe_session_id: str = Field(unique=True, index=True, nullable=False)
    stripe_customer_id: str = Field(max_length=255, nullable=False, index=True)
    stripe_subscription_id: Optional[str] = Field(default=None, max_length=255, index=True)
    
    # add foreign key
    plan_id: int = Field(foreign_key="plans.plan_id", index=True)
    
    # ex., "open", "completed", "expired"
    status: str = Field(default="open", max_length=25)
    payment_status: str = Field(default=None, max_length=75)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at: Optional[datetime] = Field(default=None)
    expired_at: Optional[datetime] = Field(default=None)
    updated_at: datetime = Field(sa_column_kwargs={"onupdate":func.now()}, nullable=True) 
    
    # create relationship
    tenant: "Tenant" = Relationship(back_populates="checkout_sessions")





# create credits usage log model
class CreditLog(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "credit_logs"

    credit_log_id: Optional[int] = Field(default=None, primary_key=True)

    amount: int = Field(nullable=False)
    balance_after: int = Field(nullable=False)
    action: str = Field(max_length=30)
    description: Optional[str] = Field(default=None, max_length=255)
    reference_id: Optional[str] = Field(default=None, max_length=255, unique=True, index=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # create relationship
    tenant: Optional["Tenant"] = Relationship(back_populates="credit_logs")





# create audit-log model
class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_logs"

    audit_id: Optional[int] = Field(default=None, primary_key=True)
    
    # who performed the action
    actor_id: int = Field(foreign_key="users.user_id", index=True)
    
    tenant_id: Optional[UUID] = Field(foreign_key="tenants.tenant_id", index=True, nullable=True)

    # who was affected(nullable for system events)
    target_user_id: Optional[int] = Field(default=None, foreign_key="users.user_id")

    action: str = Field(index=True, max_length=50)
    changes: Optional[Dict[str, Any]] = Field(default=None, sa_type=JSON, sa_column_kwargs={"nullable": True})
    
    # device + request context
    ip_address: Optional[str] = Field(default=None, max_length=70)
    user_agent: Optional[str] = Field(default=None, max_length=180)
   
    # request metadata
    endpoint: Optional[str] = Field(default=None, max_length=70)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)

    # create relationships
    tenant: "Tenant" = Relationship(back_populates="audit_logs")
    actor: Optional["User"] = Relationship(
        back_populates="performed_actions",
        sa_relationship_kwargs={"foreign_keys": "[AuditLog.actor_id]"}
    )

    target_user: Optional["User"] = Relationship(
        back_populates="targeted_actions",
        sa_relationship_kwargs={"foreign_keys": "[AuditLog.target_user_id]"} 
    )





# cargo request model
class CargoRequest(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "cargo_requests"

    request_id: UUID = Field(
        default_factory=future_uuid.uuid7, 
        primary_key=True, 
        index=True,
        nullable=False
    ) 
    
    origin: str = Field(max_length=150, nullable=False)
    dest: str = Field(max_length=150, nullable=False)
    actual_weight: Optional[Decimal] = Field(max_digits=12, decimal_places=2, ge=0, nullable=False)
    pieces: int = Field(default=1, gt=0, nullable=False)
    length: Optional[Decimal] = Field(default=None, max_digits=12, decimal_places=2)
    width: Optional[Decimal] = Field(default=None, max_digits=12, decimal_places=2)
    height: Optional[Decimal] = Field(default=None, max_digits=12, decimal_places=2)
    commodity: Optional[str] = Field(default=None, max_length=50, nullable=False)
    flight_date: Optional[date] = Field(default=None, index=True)
    volumetric_weight: Optional[Decimal] = Field(default=None, max_digits=12, decimal_places=3)
    chargeable_weight: Optional[Decimal] = Field(default=None, max_digits=12, decimal_places=3)
    estimated_volume_m3: Optional[Decimal] = Field(default=None, ge=0)
    estimated_density: Optional[Decimal] = Field(default=None, gt=0)
    intake_status: str = Field(default="collecting", max_length=30, index=True)
    has_dims: bool = Field(default=False, nullable=False)
    is_volumetric_estimated: bool = Field(default=False, nullable=False)
    needs_dims_confirmation: bool = Field(default=False, nullable=False)
    dimensions_source: str = Field(default="unknown", max_length=20)
    status: str = Field(default="INTAKE", max_length=50, nullable=False)
    
    # agent processing control
    processing_token: Optional[str] = Field(default=None, max_length=100)
    processing_started_at: Optional[datetime] = Field(default=None)
    processing_lease_expires_at: Optional[datetime] = Field(default=None)
    
    next_message_sequence: int = Field(default=1, ge=1)

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), 
        sa_column_kwargs={"onupdate":func.now()}, 
        nullable=False
    ) 
    
    # create relationships
    options: list["FlightOption"] = Relationship(
        back_populates="cargo_request",
        sa_relationship_kwargs={
            "cascade": "all, delete-orphan",
            "lazy": "selectin",
        },
    )

    booking: Optional["CargoBooking"] = Relationship(
        back_populates="cargo_request",
        sa_relationship_kwargs={
            "uselist": False,
            "lazy": "selectin",
        },
    )
    
    messages: list["CargoMessage"] = Relationship(
        back_populates="cargo_request",
        cascade_delete=True
    )

    calculations: list["CargoCalculation"] = Relationship(back_populates="cargo_request")

    __table_args__ = (
        Index("ix_cargo_route_date", "origin", "dest", "flight_date"),
        Index("ix_cargo_tenant_status", "tenant_id", "status")
    )





# cargo message model
class CargoMessage(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "cargo_messages"

    __table_args__ = (
        # ensure every message belongs to a valid request within the same tenant.
        ForeignKeyConstraint(
            ["tenant_id", "request_id"],
            [
                "cargo_requests.tenant_id",
                "cargo_requests.request_id"
            ],
            ondelete="CASCADE"
        ),
        
        # prevent duplicate sequence numbers within same cargo request.
        UniqueConstraint(
            "tenant_id",
            "request_id",
            "sequence_number",
            name="uq_cargo_message_sequence"
        ),
        
        # prevent duplicate message submissions.
        UniqueConstraint(
            "tenant_id",
            "request_id",
            "idempotency_key",
            name="uq_cargo_message_idempotency"
        ),
        
        # only allow supported message roles.
        CheckConstraint(
            "role IN ('user', 'assistant')",
            name="ck_cargo_message_role"
        ),
        
        # optimize conversation history retrieval.
        Index(
            "ix_cargo_message_conversation",
            "tenant_id",
            "request_id",
            "sequence_number"
        ),
    )

    # primary key
    message_id:  Optional[int] = Field(default=None, primary_key=True)
    
    # associated cargo request(foreign-key)
    request_id: UUID = Field(foreign_key="cargo_requests.request_id", nullable=False, index=True)

    # message role
    role: str = Field(max_length=20)

    # actual message content
    content: str = Field(nullable=False, max_length=10000)

    # message ordering
    sequence_number: int = Field(nullable=False)

    # prevent duplicate submissions
    idempotency_key: Optional[str] = Field(default=None, max_length=100)

    # additional message information
    message_metadata: Optional[dict] = Field(
        default=None,
        sa_type=JSON,
        sa_column_kwargs={
            "name": "metadata",
            "nullable": True
        }
    )

    # creation timestamp
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)

    # create relationship
    cargo_request: "CargoRequest" = Relationship(back_populates="messages")





# cargo calclation model
class CargoCalculation(SQLModel, TenantScopedMixin, table=True):

    __tablename__ = "cargo_calculations"

    __table_args__ = (
        Index(
            "ix_cargo_calculations_tenant_request",
            "tenant_id",
            "request_id",
        ),
    )
    
    calculation_id: Optional[int] = Field(default=None, primary_key=True)
    
    # add foreign key
    request_id: UUID = Field(
        foreign_key="cargo_requests.request_id",
        nullable=False,
        index=True
    )

    # calculation inputs (snapshots)
    actual_weight_kg: float = Field(gt=0, nullable=False)
    pieces: int = Field(gt=0, nullable=False)
    length_cm: Optional[float] = Field(default=None, gt=0)
    width_cm: Optional[float] = Field(default=None, gt=0)
    height_cm: Optional[float] = Field(default=None, gt=0)

    # calculation status
    calculation_status: str = Field(
        default="INCOMPLETE",
        nullable=False,
        index=True
    )

    # weight calculations
    volumetric_weight_kg: Optional[float] = Field(default=None, ge=0)
    chargeable_weight_kg: Optional[float] = Field(default=None, gt=0)

    # volume and density calculations
    volume_m3: Optional[float] = Field(default=None, gt=0)
    density_kg_m3: Optional[float] = Field(default=None, gt=0)
    density_classification: Optional[str] = Field(default=None)

    # aircraft selection
    aircraft_category: Optional[str] = Field(default=None)
    recommended_aircraft: Optional[str] = Field(default=None)
    requires_freighter: Optional[bool] = Field(default=None)
    aircraft_selection_reason: Optional[str] = Field(default=None)

    # missing calculation inputs
    missing_inputs: list[str] = Field(
        default_factory=list,
        sa_type=JSON,
        nullable=False
    )

    # algorithm version
    algorithm_version: str = Field(default="algo2_v1", nullable=False)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)
    
    # add relationship
    cargo_request: Optional["CargoRequest"] = Relationship(back_populates="calculations")
    




# create flight-option model
class FlightOption(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "flight_options"

    option_id: Optional[int] = Field(default=None, primary_key=True)

    # add foreign-key
    request_id: UUID = Field(foreign_key="cargo_requests.request_id", nullable=False, index=True)

    rank: int = Field(gt=0, nullable=False)
    airline: str = Field(max_length=120, nullable=False)
    flight_no: Optional[str] = Field(default=None, max_length=30)
    departure: Optional[datetime] = Field(default=None, sa_type=datetime(timezone=True))
    aircraft: Optional[str] = Field(default=None, max_length=100)
    transit_hours: Optional[Decimal] = Field(default=None, max_digits=8, decimal_places=2)
    base_price_usd: Optional[Decimal] = Field(default=None, max_digits=14, decimal_places=2)
    est_price_usd: Optional[Decimal] = Field(default=None, max_digits=14, decimal_places=2)
    source: str = Field(default="UNKNOWN", max_length=100, nullable=False)
    status: str = Field(default="AVAILABLE", max_length=50, index=True, nullable=False)
    expires_at: Optional[datetime] = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=30)
    )
    
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)

    # create relationship
    cargo_request: CargoRequest = Relationship(back_populates="options")
    
    __table_args__ = (
        UniqueConstraint("request_id", "rank", name="uq_flight_option_request_rank"),
    )





# create cargo-booking model
class CargoBooking(SQLModel, TenantScopedMixin, table=True):
    __tablename__ = "cargo_bookings"

    booking_id: Optional[int] = Field(default=None, primary_key=True)
    
    # add foreign-key
    request_id: UUID = Field(foreign_key="cargo_requests.request_id", nullable=False, unique=True, index=True)

    selected_option_id: int = Field(foreign_key="flight_options.option_id", nullable=False, index=True)
    awb: Optional[str] = Field(default=None, max_length=50, unique=True)
    status: str = Field(default="pending", max_length=50, index=True, nullable=False)
    human_choice: bool = Field(default=True, nullable=False)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)
    
    # create relationships
    cargo_request: CargoRequest = Relationship(
        back_populates="booking",
        sa_relationship_kwargs={"foreign_keys": "[CargoBooking.request_id]"}
    )
    
    selected_option: FlightOption = Relationship(
        back_populates="bookings",
        sa_relationship_kwargs={"foreign_keys": "[CargoBooking.selected_option_id]"}
    )





# create flight-cache model
class FlightCache(SQLModel, table=True):
    __tablename__ = "flight_cache"

    cache_id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: UUID = Field(foreign_key="tenants.tenant_id", primary_key=True, index=True, nullable=False)
    cache_key: str = Field(max_length=255, nullable=False)
    route: str = Field(max_length=255, nullable=False, index=True)
    data: Dict[str, Any] = Field(default_factory=dict, sa_type=JSON, nullable=False)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at: Optional[datetime] = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(hours=6), 
        index=True
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "cache_key", name="uq_flight_cache_tenant_key"),
    )





# fix forward reference
RolePermission.model_rebuild()
Role.model_rebuild()
Permission.model_rebuild()
User.model_rebuild()
Tenant.model_rebuild()
TenantMembership.model_rebuild()
TenantInvitation.model_rebuild()
ApiProject.model_rebuild()
APIKey.model_rebuild()
APIUsageLog.model_rebuild()
Plan.model_rebuild()
Subscription.model_rebuild()
WebhookEvent.model_rebuild()
BillingAudit.model_rebuild()
StripeCheckoutSession.model_rebuild()
CreditLog.model_rebuild()
AuditLog.model_rebuild()
CargoRequest.model_rebuild()
FlightOption.model_rebuild()
CargoBooking.model_rebuild()
FlightCache.model_rebuild()
CargoMessage.model_rebuild()
CargoCalculation.model_rebuild()