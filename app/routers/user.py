from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user, get_db
from app.core.rate_limit import register_rate_limiter, user_me_rate_limiter
from app.models.user import User
from app.schemas.user import UserCreate, UserResponse
from app.services.user_services import create_user

router = APIRouter(
    prefix="/users",
    tags=["Users"]
)


@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    user: UserCreate,
    _: None = Depends(register_rate_limiter),
    db: Session = Depends(get_db),
) -> UserResponse:
    new_user = create_user(user, db)
    if not new_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists"
        )
    return new_user


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(user_me_rate_limiter)):
    return current_user