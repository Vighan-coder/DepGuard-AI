from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.api.routes.scan import router as scan_router
from backend.api.routes.auth import router as auth_router
from backend.database import init_db
from fastapi.staticfiles import StaticFiles
from backend.api.routes.github import router as github_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="DepGuard AI",
    description="AI-powered Dependency Security Platform",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router, prefix="/api/scan", tags=["Dependency Scan"])
app.include_router(auth_router, prefix="/api/auth", tags=["Authentication"])
app.include_router(github_router, prefix="/api/github", tags=["GitHub"])
app.mount("/app", StaticFiles(directory="frontend", html=True), name="frontend")


@app.get("/")
def home():
    return {
        "message": "Welcome to DepGuard AI",
        "status": "Backend is running successfully",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "DepGuard AI",
    }