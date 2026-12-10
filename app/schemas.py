"""Request and response models.

Every input model inherits from Strict, which rejects unknown fields. That single rule is what
stops clients from sending their own role, price, status or total.
"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import OrderStatus, Role


class Strict(BaseModel):
    """Input models reject unknown fields: no mass assignment (role, price, status...)."""

    model_config = ConfigDict(extra="forbid")


class RegisterIn(Strict):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginIn(Strict):
    email: EmailStr
    password: str = Field(max_length=128)


class RefreshIn(Strict):
    refresh_token: str = Field(max_length=200)


class PasswordChangeIn(Strict):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: EmailStr
    role: Role


class ProductIn(Strict):
    sku: str = Field(pattern=r"^[A-Z0-9-]{3,64}$")
    name: str = Field(min_length=1, max_length=200)
    price_cents: int = Field(gt=0, le=100_000_000)
    currency: str = Field(default="EUR", pattern=r"^[A-Z]{3}$")
    stock: int = Field(ge=0, le=1_000_000)


class ProductOut(ProductIn):
    model_config = ConfigDict(from_attributes=True)
    id: str


class OrderLineIn(Strict):
    product_id: str
    quantity: int = Field(gt=0, le=100)


class OrderIn(Strict):
    items: list[OrderLineIn] = Field(min_length=1, max_length=50)
    coupon_code: str | None = Field(default=None, pattern=r"^[A-Za-z0-9-]{3,32}$")


class OrderItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    product_id: str
    quantity: int
    unit_price_cents: int


class OrderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    status: OrderStatus
    subtotal_cents: int
    discount_cents: int
    total_cents: int
    currency: str
    coupon_code: str | None
    payment_intent_id: str | None
    items: list[OrderItemOut]
    created_at: datetime


class CouponIn(Strict):
    code: str = Field(pattern=r"^[A-Z0-9-]{3,32}$")
    percent_off: int = Field(ge=1, le=100)
    max_redemptions: int = Field(ge=1, le=1_000_000)
    expires_at: datetime | None = None


class CouponOut(CouponIn):
    model_config = ConfigDict(from_attributes=True)
    redeemed: int


class RefundIn(Strict):
    reason: str = Field(min_length=3, max_length=300)


class OutboxOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    topic: str
    payload: dict
    attempts: int
    last_error: str | None
    created_at: datetime


class ReconciliationOut(BaseModel):
    orders_by_status: dict[str, int]
    revenue_cents: dict[str, int]
    paid_without_payment_event: list[str]
    overdue_unpaid: list[str]
    dead_letters: int
    healthy: bool


class PaymentIntentOut(BaseModel):
    payment_intent_id: str
    amount_cents: int
    currency: str
