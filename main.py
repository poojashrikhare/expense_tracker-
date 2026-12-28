
import base64
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from database import Base, SessionLocal, engine
import schema

# Create FastAPI application
app = FastAPI()

PASSWORD_HASH_ITERATIONS = 600_000
JWT_ALGORITHM = "HS256"
JWT_EXPIRES_MINUTES = 30
bearer_scheme = HTTPBearer(auto_error=False)


@app.on_event("startup")
def create_tables():
    # Importing schema registers User and Transaction with Base.metadata.
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()

@app.get("/")
def home():
    return {"message": "Health Check OK!"}


@app.get("/database/check")
def check_database(db: Session = Depends(get_db)):

    result = db.execute(text("SELECT DATABASE()"))

    return {
        "message": "Database connected successfully",
        "database": result.scalar()
    }


class SignupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    )
    salt_text = base64.b64encode(salt).decode("ascii")
    hash_text = base64.b64encode(password_hash).decode("ascii")
    return f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}${salt_text}${hash_text}"


def verify_password(password: str, stored_password: str) -> bool:
    if not stored_password.startswith("pbkdf2_sha256$"):
        return hmac.compare_digest(password, stored_password)

    try:
        algorithm, iterations, salt_text, hash_text = stored_password.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_text, validate=True)
        expected_hash = base64.b64decode(hash_text, validate=True)
        actual_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual_hash, expected_hash)


def get_jwt_secret_key() -> str:
    secret_key = os.getenv("JWT_SECRET_KEY")
    if not secret_key or len(secret_key.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT_SECRET_KEY must be configured with at least 32 bytes",
        )
    return secret_key


def create_access_token(user_id: int) -> str:
    secret_key = get_jwt_secret_key()

    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "iat": now,
            "exp": now + timedelta(minutes=JWT_EXPIRES_MINUTES),
        },
        secret_key,
        algorithm=JWT_ALGORITHM,
    )


@app.post("/api/v1/signup", status_code=status.HTTP_201_CREATED)
def sign_up(data: SignupRequest, db: Session = Depends(get_db)):
    name = data.name.strip()
    email = data.email.strip().lower()

    if not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="A valid name and email are required",
        )

    if db.query(schema.User).filter(schema.User.email == email).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        )

    user = schema.User(
        name=name,
        email=email,
        password=hash_password(data.password),
    )
    db.add(user)

    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        )

    return {
        "message": "Signup successful",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
        },
    }


# @app.post("/api/v1/login")
# def login():
#     return {
#         "message": "Login successfully",
    # }




class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8)
        
@app.post("/api/v1/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    email = data.email.strip().lower()
    password = data.password

    if not email or not password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Email and password are required",
        )

    user = db.query(schema.User).filter(schema.User.email == email).first()
    if not user or not verify_password(password, user.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.password.startswith("pbkdf2_sha256$"):
        user.password = hash_password(password)
        db.commit()

    access_token = create_access_token(user.id)

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
        },
    }

def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized

    try:
        payload = jwt.decode(
            credentials.credentials,
            get_jwt_secret_key(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp"]},
        )
        user_id = int(payload["sub"])
    except (jwt.InvalidTokenError, TypeError, ValueError):
        raise unauthorized

    user = db.query(schema.User).filter(schema.User.id == user_id).first()
    if user is None:
        raise unauthorized
    return user


@app.get("/api/v1/me")
def login_user(user: schema.User = Depends(get_current_user)):
    return {
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "balance": user.balance,
        },
    }

@app.put(
    "/api/v1/me",
    response_model=schema.ProfileResponse
)
def update_profile(
    request: schema.UpdateProfile,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):

    # Step 1: Find the logged-in user

    user = db.query(schema.User).filter(
        schema.User.id == current_user.id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    # Step 2: Check whether mobile number
    # is already registered with another user

    existing_user = db.query(schema.User).filter(
        schema.User.mobile_number == request.mobile_number,
        schema.User.id != current_user.id
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Mobile number already registered"
        )

    # Step 3: Update name and mobile number

    user.name = request.name

    user.mobile_number = request.mobile_number

    # Step 4: Save changes in database

    db.commit()

    # Step 5: Refresh user object

    db.refresh(user)

    # Step 6: Return updated profile

    return user



@app.get("/api/v1/balance")
def get_balance(
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    # Step 1: Find all transactions of the logged-in user
    transactions = db.query(schema.Transaction).filter(
        schema.Transaction.user_id == current_user.id
    ).all()

    # Step 2: Initialize balance
    balance = 0.0

    # Step 3: Calculate balance
    for transaction in transactions:
        if transaction.mode == "Income":
            balance += transaction.amount
        elif transaction.mode == "Expense":
            balance -= transaction.amount

    # Step 4: Return current balance
    return {
        "message": "Get current balance successfully",
        "user_id": current_user.id,
        "balance": balance
    }


from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

import schema


@app.post(
    "/api/v1/transactions",
    response_model=schema.TransactionResponse,
    status_code=status.HTTP_201_CREATED
)
def add_transaction(
    request: schema.TransactionCreate,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):

    # Step 1: Identify the logged-in user

    user = db.query(schema.User).filter(
        schema.User.id == current_user.id
    ).first()

    # Step 2: Check whether user exists

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Step 3: Validate transaction amount

    if request.amount <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Transaction amount must be greater than zero"
        )

    # Step 4: Validate transaction type

    if request.transaction_type not in ["Income", "Expense"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Transaction type must be Income or Expense"
        )

    # Step 5: Create transaction object

    new_transaction = schema.Transaction(

        user_id=current_user.id,

        amount=request.amount,

        description=request.description,

        transaction_type=request.transaction_type,

        category=request.category,

        transaction_date=request.transaction_date
    )

    # Step 6: Add transaction to database

    db.add(new_transaction)

    # Step 7: Save changes permanently

    db.commit()

    # Step 8: Refresh object to get generated database ID

    db.refresh(new_transaction)

    # Step 9: Return transaction details

    return new_transaction



@app.get(
    "/api/v1/transactions",
    response_model=list[schema.TransactionResponse]
)
def get_transactions(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):

    # Step 1: Identify the logged-in user
    user_id = current_user.id

    # Step 2: Retrieve all transactions belonging to this user
    transactions = db.query(schema.Transaction).filter(
        schema.Transaction.user_id == user_id
    ).all()

    # Step 3: Return the transactions
    return transactions


@app.get(
    "/api/v1/transactions/{id}",
    response_model=schema.TransactionResponse
)
def get_transaction(
    id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):

    # Step 1: Search for the transaction
    transaction = db.query(schema.Transaction).filter(
        schema.Transaction.id == id,
        schema.Transaction.user_id == current_user.id
    ).first()

    # Step 2: Check whether transaction exists
    if not transaction:
        raise HTTPException(
            status_code=404,
            detail="Transaction not found"
        )

    # Step 3: Return transaction details
    return transaction

@app.put("/api/v1/transactions/{id}")
def update_transaction(id: int):
    return {
        "message": "Update transaction successfully",
    }


@app.delete("/api/v1/transactions/{id}")
def delete_transaction(id: int):    
    return {
        "message": "Delete transaction successfully",
    }   


@app.get("/api/v1/summary")
def get_summary():
    return {
        "message": "Get financial summary successfully",
    }       
    
