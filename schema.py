from pydantic import BaseModel
from sqlalchemy import (
    Column,
    Integer,
    String,
    Numeric,
    DateTime,
    ForeignKey,
    func
)
from sqlalchemy.orm import relationship
from database import Base


class User(Base):

    __tablename__ = "users"

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    name = Column(String(100), nullable=False)

    email = Column(
        String(255),
        nullable=False,
        unique=True
    )

    password = Column(String(255), nullable=False)

    balance = Column(
        Numeric(12, 2),
        nullable=False,
        server_default="0"
    )

    transactions = relationship(
        "Transaction",
        back_populates="user"
    )


class Transaction(Base):

    __tablename__ = "transactions"

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    amount = Column(Numeric(12, 2), nullable=False)

    date = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )

    mode = Column(String(50), nullable=False)

    item = Column(String(255), nullable=False)

    description = Column(String(500), nullable=True)

    user = relationship(
        "User",
        back_populates="transactions"
    )

class ProfileResponse(BaseModel):
    id: int
    name: str
    email: str


class UpdateProfile(BaseModel):
    name: str
    email: str