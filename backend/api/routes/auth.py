import os
import httpx
from dotenv import load_dotenv
from fastapi import APIRouter, HTTPException, Header
from pydantic import BaseModel
from backend.database import (
    create_user,
    authenticate_user,
    upsert_google_user,
    create_session,
    get_user_by_token,
    delete_session,
)

load_dotenv()

router = APIRouter()


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class GoogleAuthRequest(BaseModel):
    credential: str


@router.get("/config")
def auth_config():
    cid = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if "your_" in cid:
        cid = ""
    return {"google_client_id": cid}


@router.post("/register")
def register(payload: RegisterRequest):
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    if "@" not in payload.email:
        raise HTTPException(status_code=400, detail="Please enter a valid email address")

    user = create_user(payload.name, payload.email, payload.password)
    if not user:
        raise HTTPException(status_code=409, detail="An account with this email already exists")

    token = create_session(user["id"])
    return {"token": token, "user": user}


@router.post("/login")
def login(payload: LoginRequest):
    user = authenticate_user(payload.email, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_session(user["id"])
    return {"token": token, "user": user}


@router.post("/google")
async def google_login(payload: GoogleAuthRequest):
    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not google_client_id or "your_" in google_client_id:
        raise HTTPException(status_code=503, detail="GOOGLE_CLIENT_ID is not configured on the server")

    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"id_token": payload.credential},
        )
    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid Google credential")

    info = resp.json()
    if info.get("aud") != google_client_id:
        raise HTTPException(status_code=401, detail="Google token audience mismatch")
    if str(info.get("email_verified")).lower() != "true":
        raise HTTPException(status_code=401, detail="Google email is not verified")

    email = info.get("email", "")
    name = info.get("name") or email.split("@")[0]
    picture = info.get("picture")

    user = upsert_google_user(name=name, email=email, avatar_url=picture)
    token = create_session(user["id"])
    return {"token": token, "user": user}


@router.get("/me")
def me(authorization: str | None = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.removeprefix("Bearer ").strip()
    user = get_user_by_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Session expired or invalid")
    return {"user": user}


@router.post("/logout")
def logout(authorization: str | None = Header(None)):
    if authorization and authorization.startswith("Bearer "):
        delete_session(authorization.removeprefix("Bearer ").strip())
    return {"status": "logged_out"}