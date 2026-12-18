from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.security import HTTPBearer
from pydantic import BaseModel, Field

from . import flow

router = APIRouter(prefix="/kiro/browser/session", tags=["solve"])
_bearer = HTTPBearer(auto_error=False)


class _StrictModel(BaseModel):
    model_config = {"extra": "forbid"}


class StartRequest(_StrictModel):
    verification_url: str
    proxy: Optional[str] = None
    timeout_s: int = Field(120, ge=15, le=180)
    browser_mode: Optional[str] = Field(None, description="visible | hidden | headless")
    locale: Optional[str] = None
    timezone: Optional[str] = None
    fingerprint_seed: Optional[int] = Field(None, ge=10000, le=99999)


class SessionRequest(_StrictModel):
    session_id: str


class EmailRequest(SessionRequest):
    email: str
    timeout_s: int = Field(30, ge=5, le=120)


class ProfileRequest(SessionRequest):
    full_name: str
    email: Optional[str] = None
    timeout_s: int = Field(30, ge=5, le=120)


class OTPRequest(SessionRequest):
    code: str
    timeout_s: int = Field(30, ge=5, le=120)


class PasswordRequest(SessionRequest):
    password: str
    timeout_s: int = Field(45, ge=10, le=180)


class DeviceRequest(SessionRequest):
    user_code: Optional[str] = None
    verification_url: Optional[str] = None
    timeout_s: int = Field(180, ge=15, le=600)


class RuntimeAuthorizeRequest(SessionRequest):
    authorization_url: str
    callback_url: str
    expected_state: Optional[str] = None
    timeout_s: int = Field(180, ge=15, le=600)


def _http_error(error: Exception) -> HTTPException:
    if isinstance(error, flow.KiroBrowserFlowError):
        status = 404 if error.stage == "browser_session" else 409
        return HTTPException(
            status,
            detail={"error": str(error), "stage": error.stage, "retryable": error.retryable,
                    "input_not_started": error.input_not_started},
        )
    return HTTPException(500, "Kiro browser flow failed")


@router.post("/start", dependencies=[Depends(_bearer)])
async def start(req: StartRequest):
    try:
        return await flow.start_session(
            verification_url=req.verification_url,
            proxy=req.proxy or "",
            timeout_s=req.timeout_s,
            browser_mode=req.browser_mode or "",
            locale=req.locale or "",
            timezone=req.timezone or "",
            fingerprint_seed=req.fingerprint_seed,
        )
    except Exception as error:
        raise _http_error(error) from error


@router.post("/submit-email", dependencies=[Depends(_bearer)])
async def submit_email(req: EmailRequest):
    try:
        return await flow.submit_email(req.session_id, req.email, timeout_s=req.timeout_s)
    except Exception as error:
        raise _http_error(error) from error


@router.post("/submit-profile", dependencies=[Depends(_bearer)])
async def submit_profile(req: ProfileRequest):
    try:
        return await flow.submit_profile(
            req.session_id,
            req.full_name,
            email=req.email or "",
            timeout_s=req.timeout_s,
        )
    except Exception as error:
        raise _http_error(error) from error


@router.post("/submit-otp", dependencies=[Depends(_bearer)])
async def submit_otp(req: OTPRequest):
    try:
        return await flow.submit_otp(req.session_id, req.code, timeout_s=req.timeout_s)
    except Exception as error:
        raise _http_error(error) from error


@router.post("/submit-password", dependencies=[Depends(_bearer)])
async def submit_password(req: PasswordRequest):
    try:
        return await flow.submit_password(req.session_id, req.password, timeout_s=req.timeout_s)
    except Exception as error:
        raise _http_error(error) from error


@router.post("/complete-device", dependencies=[Depends(_bearer)])
async def complete_device(req: DeviceRequest):
    try:
        return await flow.complete_device(
            req.session_id,
            user_code=req.user_code or "",
            verification_url=req.verification_url or "",
            timeout_s=req.timeout_s,
        )
    except Exception as error:
        raise _http_error(error) from error


@router.post("/runtime-authorize", dependencies=[Depends(_bearer)])
async def runtime_authorize(req: RuntimeAuthorizeRequest):
    try:
        return await flow.runtime_authorize(
            req.session_id,
            authorization_url=req.authorization_url,
            callback_url=req.callback_url,
            expected_state=req.expected_state or "",
            timeout_s=req.timeout_s,
        )
    except Exception as error:
        raise _http_error(error) from error


@router.get("/state/{session_id}", dependencies=[Depends(_bearer)])
async def state(session_id: str):
    try:
        return await flow.get_state(session_id)
    except Exception as error:
        raise _http_error(error) from error


@router.post("/close", dependencies=[Depends(_bearer)])
async def close(req: SessionRequest):
    return {"ok": True, "closed": await flow.close_session(req.session_id)}


def register_kiro_browser(app: FastAPI) -> None:
    app.include_router(router)
    app.router.add_event_handler("shutdown", flow.close_all_sessions)


__all__ = [
    "DeviceRequest",
    "EmailRequest",
    "OTPRequest",
    "PasswordRequest",
    "ProfileRequest",
    "RuntimeAuthorizeRequest",
    "SessionRequest",
    "StartRequest",
    "register_kiro_browser",
    "router",
]
