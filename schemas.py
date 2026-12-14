"""Pydantic v2 request/response schemas with strict validation."""

from datetime import date, timedelta
from typing import Literal
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

AllowedCategory = Literal[
    "vehicles",
    "cameras",
    "electronics",
    "furniture",
    "tools",
    "properties",
    "sports",
]


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    city: str = Field(default="Bengaluru, IN", min_length=2, max_length=80)

    @field_validator("name", "city")
    @classmethod
    def strip_text(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class ItemCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=120)
    category: AllowedCategory
    price_per_day: int = Field(..., gt=0, le=500000)
    deposit: int | None = Field(default=None, ge=0, le=1000000)
    area: str = Field(..., min_length=2, max_length=80)
    city: str = Field(default="Bengaluru, IN", min_length=2, max_length=80)
    description: str = Field(..., min_length=10, max_length=2000)
    image_url: str = Field(default="", max_length=500)
    images: list[str] = Field(default_factory=list, max_length=5)
    lat: float | None = Field(default=None, ge=-90.0, le=90.0)
    lng: float | None = Field(default=None, ge=-180.0, le=180.0)
    delivery_available: bool = False
    delivery_fee: int = Field(default=0, ge=0, le=50000)
    badge: Literal["Instant Rent", "Available"] = "Instant Rent"

    @field_validator("title", "area", "city", "description")
    @classmethod
    def strip_required(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned

    @field_validator("image_url")
    @classmethod
    def validate_image_url(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned and not (
            cleaned.startswith("https://")
            or cleaned.startswith("http://")
            or cleaned.startswith("/uploads/")
        ):
            raise ValueError("image_url must start with http://, https://, or /uploads/")
        return cleaned

    @field_validator("images")
    @classmethod
    def validate_images_list(cls, v: list[str]) -> list[str]:
        cleaned_list = []
        for url in v:
            u = url.strip()
            if u and not (
                u.startswith("https://")
                or u.startswith("http://")
                or u.startswith("/uploads/")
            ):
                raise ValueError("Each image URL must start with http://, https://, or /uploads/")
            if u:
                cleaned_list.append(u)
        return cleaned_list


class BookingCreateRequest(BaseModel):
    item_id: str = Field(..., min_length=1, max_length=64)
    start_date: date
    end_date: date
    delivery_mode: Literal["pickup", "delivery"] = "pickup"

    @model_validator(mode="after")
    def validate_dates(self) -> "BookingCreateRequest":
        today = date.today()
        if self.start_date < today:
            raise ValueError("start_date cannot be in the past.")
        if self.end_date <= self.start_date:
            raise ValueError("end_date must be after start_date.")
        if (self.end_date - self.start_date) > timedelta(days=365):
            raise ValueError("Rental duration cannot exceed 365 days.")
        return self


class ItemUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=120)
    price_per_day: int | None = Field(default=None, gt=0, le=500000)
    deposit: int | None = Field(default=None, ge=0, le=1000000)
    description: str | None = Field(default=None, min_length=10, max_length=2000)
    lat: float | None = Field(default=None, ge=-90.0, le=90.0)
    lng: float | None = Field(default=None, ge=-180.0, le=180.0)
    is_available: bool | None = None

    @field_validator("title", "description")
    @classmethod
    def strip_optional_text(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class BookingStatusUpdateRequest(BaseModel):
    status: Literal["approved", "rejected", "cancelled", "completed"]


class ConversationCreateRequest(BaseModel):
    item_id: str = Field(..., min_length=1, max_length=64)


class MessageCreateRequest(BaseModel):
    body: str = Field(..., min_length=1, max_length=1000)

    @field_validator("body")
    @classmethod
    def strip_body(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Message cannot be empty.")
        return cleaned


class ReviewCreateRequest(BaseModel):
    booking_id: str = Field(..., min_length=1, max_length=64)
    rating: int = Field(..., ge=1, le=5)
    comment: str = Field(..., min_length=3, max_length=1000)

    @field_validator("comment")
    @classmethod
    def strip_comment(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Review comment cannot be empty.")
        return cleaned


class CheckoutRequest(BaseModel):
    booking_id: str = Field(..., min_length=1, max_length=64)
    payment_method: Literal["upi", "card", "netbanking"] = "upi"


class ProfileUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    city: str | None = Field(default=None, min_length=2, max_length=80)

    @field_validator("name", "city")
    @classmethod
    def strip_profile(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)


class KycRequest(BaseModel):
    note: str = Field(..., min_length=5, max_length=500)


class HandoverUpdateRequest(BaseModel):
    handover_notes: str | None = Field(default=None, max_length=1000)
    return_notes: str | None = Field(default=None, max_length=1000)
    handover_photo_url: str | None = Field(default=None, max_length=500)

    @field_validator("handover_photo_url")
    @classmethod
    def validate_photo(cls, v: str | None) -> str | None:
        if v is None:
            return None
        c = v.strip()
        if c and not (c.startswith("/uploads/") or c.startswith("https://") or c.startswith("http://")):
            raise ValueError("Invalid handover photo URL.")
        return c


class DepositSettlementRequest(BaseModel):
    deducted_amount: int = Field(default=0, ge=0, le=1000000)
    deduction_reason: str = Field(default="", max_length=500)


class DisputeCreateRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=1000)


class ReportCreateRequest(BaseModel):
    target_type: Literal["listing", "user"]
    target_id: str = Field(..., min_length=1, max_length=64)
    reason: Literal["spam", "scam", "inappropriate", "damaged_item", "other"]
    details: str = Field(default="", max_length=1000)


class AdminKycDecisionRequest(BaseModel):
    decision: Literal["verified", "rejected"]
    note: str = Field(default="", max_length=500)


class AdminUserStatusRequest(BaseModel):
    is_active: bool


class AdminDisputeSettleRequest(BaseModel):
    deducted_amount: int = Field(..., ge=0, le=1000000)
    resolution_note: str = Field(default="", max_length=500)


class VerifyOtpRequest(BaseModel):
    otp: str = Field(..., min_length=4, max_length=6)
    notes: str = Field(default="", max_length=1000)
    photo_url: str = Field(default="", max_length=500)


class OfferCreateRequest(BaseModel):
    proposed_price_per_day: int = Field(..., gt=0, le=500000)
    start_date: date
    end_date: date

    @model_validator(mode="after")
    def validate_offer_dates(self) -> "OfferCreateRequest":
        if self.start_date < date.today():
            raise ValueError("start_date cannot be in the past.")
        if self.end_date <= self.start_date:
            raise ValueError("end_date must be after start_date.")
        if (self.end_date - self.start_date) > timedelta(days=365):
            raise ValueError("Duration cannot exceed 365 days.")
        return self


class OfferRespondRequest(BaseModel):
    action: Literal["accept", "counter", "decline"]
    counter_price: int | None = Field(default=None, gt=0, le=500000)


class SavedSearchCreateRequest(BaseModel):
    query: str = Field(default="", max_length=100)
    category: str = Field(default="all", max_length=40)
    max_price: int | None = Field(default=None, gt=0, le=500000)
    max_distance_km: float | None = Field(default=None, gt=0, le=500)


class ExtendBookingRequest(BaseModel):
    new_end_date: date
