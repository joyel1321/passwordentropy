from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.utils.password_analyzer import analyze_password


app = FastAPI()


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class PasswordRequest(BaseModel):
    password: str


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/api/calculate")
def calculate_password(data: PasswordRequest):
    return analyze_password(data.password)