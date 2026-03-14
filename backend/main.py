from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, Integer, String, Date, DateTime, Boolean, Text, Enum, ForeignKey, func, and_
from sqlalchemy.types import Numeric as Decimal
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import Session, sessionmaker, relationship
from sqlalchemy.sql import extract
from pydantic import BaseModel
from typing import Optional, List
from datetime import date, datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext

# ─────────────────────────────────────────────
# ⚠️  CHANGE YOUR MYSQL PASSWORD BELOW
# ─────────────────────────────────────────────
DATABASE_URL = "mysql+pymysql://root:root@localhost/pg_management"

SECRET_KEY = "pg-management-secret-key-india-2024"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 8

# ─── App Setup ───────────────────────────────
app = FastAPI(title="PG Management API", version="1.0.0")
app.mount("/static", StaticFiles(directory="frontend"), name="static")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Database ────────────────────────────────
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ─── Database Models ─────────────────────────
class RoomDB(Base):
    __tablename__ = "rooms"
    id = Column(Integer, primary_key=True, index=True)
    room_number = Column(String(10), unique=True, nullable=False)
    floor = Column(Integer, default=1)
    sharing_type = Column(Enum('1','2','3','4'), nullable=False)
    total_capacity = Column(Integer, nullable=False)
    occupied_count = Column(Integer, default=0)
    monthly_rent = Column(Decimal(10,2), nullable=False)
    amenities = Column(Text)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    guests = relationship("GuestDB", back_populates="room")

class GuestDB(Base):
    __tablename__ = "guests"
    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(100), nullable=False)
    phone = Column(String(15), nullable=False)
    email = Column(String(100))
    aadhaar_number = Column(String(12))
    emergency_contact_name = Column(String(100))
    emergency_contact_phone = Column(String(15))
    room_id = Column(Integer, ForeignKey("rooms.id"), nullable=False)
    join_date = Column(Date, nullable=False)
    expected_vacate_date = Column(Date)
    actual_vacate_date = Column(Date)
    monthly_rent = Column(Decimal(10,2), nullable=False)
    security_deposit = Column(Decimal(10,2), default=0)
    status = Column(Enum('active','vacated','notice'), default='active')
    notes = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    room = relationship("RoomDB", back_populates="guests")
    payments = relationship("PaymentDB", back_populates="guest", cascade="all, delete")

class PaymentDB(Base):
    __tablename__ = "payments"
    id = Column(Integer, primary_key=True, index=True)
    guest_id = Column(Integer, ForeignKey("guests.id"), nullable=False)
    payment_month = Column(Date, nullable=False)
    due_date = Column(Date, nullable=False)
    actual_amount = Column(Decimal(10,2), nullable=False)
    paid_amount = Column(Decimal(10,2), default=0)
    payment_date = Column(Date)
    payment_mode = Column(Enum('cash','upi','bank_transfer','cheque','online'))
    transaction_id = Column(String(100))
    status = Column(Enum('pending','partial','paid','overdue'), default='pending')
    remarks = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    guest = relationship("GuestDB", back_populates="payments")

class UserDB(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True)
    email = Column(String(100), unique=True)
    password_hash = Column(String(255))
    full_name = Column(String(100))
    role = Column(Enum('admin','staff'), default='staff')
    is_active = Column(Boolean, default=True)

# ─── Pydantic Schemas ────────────────────────
class RoomCreate(BaseModel):
    room_number: str
    floor: int = 1
    sharing_type: str
    total_capacity: int
    monthly_rent: float
    amenities: Optional[str] = None

class GuestCreate(BaseModel):
    full_name: str
    phone: str
    email: Optional[str] = None
    aadhaar_number: Optional[str] = None
    emergency_contact_name: Optional[str] = None
    emergency_contact_phone: Optional[str] = None
    room_id: int
    join_date: date
    monthly_rent: float
    security_deposit: float = 0.0
    notes: Optional[str] = None

class PaymentCreate(BaseModel):
    guest_id: int
    payment_month: date
    due_date: date
    actual_amount: float
    paid_amount: float = 0.0
    payment_date: Optional[date] = None
    payment_mode: Optional[str] = None
    transaction_id: Optional[str] = None
    remarks: Optional[str] = None

class PaymentUpdate(BaseModel):
    paid_amount: float
    payment_date: Optional[date] = None
    payment_mode: Optional[str] = None
    transaction_id: Optional[str] = None
    remarks: Optional[str] = None

class LoginRequest(BaseModel):
    username: str
    password: str

# ─── Auth ────────────────────────────────────
def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token")
        user = db.query(UserDB).filter(UserDB.username == username).first()
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ─── AUTH ROUTES ─────────────────────────────
@app.post("/api/token", tags=["Auth"])
def login(request: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.username == request.username).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    try:
        password_ok = pwd_context.verify(request.password, user.password_hash)
    except Exception:
        password_ok = (request.password == user.password_hash)
    if not password_ok:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer",
            "user": {"id": user.id, "name": user.full_name, "role": user.role}}
# ─── ROOM ROUTES ─────────────────────────────
@app.get("/api/rooms", tags=["Rooms"])
def get_rooms(sharing_type: Optional[str] = None, db: Session = Depends(get_db), user=Depends(get_current_user)):
    query = db.query(RoomDB).filter(RoomDB.is_active == True)
    if sharing_type:
        query = query.filter(RoomDB.sharing_type == sharing_type)
    rooms = query.all()
    return [{"id": r.id, "room_number": r.room_number, "floor": r.floor,
             "sharing_type": r.sharing_type, "total_capacity": r.total_capacity,
             "occupied_count": r.occupied_count, "available_beds": r.total_capacity - r.occupied_count,
             "monthly_rent": float(r.monthly_rent), "amenities": r.amenities,
             "is_active": r.is_active} for r in rooms]
@app.get("/")
def serve_frontend():
    return FileResponse("frontend/index.html")

@app.post("/api/rooms", tags=["Rooms"])
def create_room(room: RoomCreate, db: Session = Depends(get_db), user=Depends(get_current_user)):
    db_room = RoomDB(**room.dict())
    db.add(db_room)
    db.commit()
    db.refresh(db_room)
    return {"id": db_room.id, "message": "Room created"}

# ─── GUEST ROUTES ────────────────────────────
@app.get("/api/guests", tags=["Guests"])
def get_guests(
    status: Optional[str] = None,
    room_number: Optional[str] = None,
    sharing_type: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user)
):
    query = db.query(GuestDB).join(RoomDB)
    if status:
        query = query.filter(GuestDB.status == status)
    if room_number:
        query = query.filter(RoomDB.room_number == room_number)
    if sharing_type:
        query = query.filter(RoomDB.sharing_type == sharing_type)
    if search:
        query = query.filter(
            GuestDB.full_name.ilike(f"%{search}%") |
            GuestDB.phone.ilike(f"%{search}%")
        )
    guests = query.all()
    result = []
    for g in guests:
        total_paid = sum(float(p.paid_amount) for p in g.payments)
        total_due = sum(float(p.actual_amount) for p in g.payments)
        latest_payments = sorted(g.payments, key=lambda p: p.payment_month, reverse=True)
        lp = latest_payments[0] if latest_payments else None
        result.append({
            "id": g.id, "full_name": g.full_name, "phone": g.phone, "email": g.email,
            "room_id": g.room_id, "room_number": g.room.room_number,
            "sharing_type": g.room.sharing_type, "floor": g.room.floor,
            "join_date": str(g.join_date), "monthly_rent": float(g.monthly_rent),
            "security_deposit": float(g.security_deposit), "status": g.status,
            "total_paid": total_paid, "total_due": total_due,
            "total_balance": total_due - total_paid,
            "latest_payment": {
                "id": lp.id, "payment_month": str(lp.payment_month),
                "actual_amount": float(lp.actual_amount), "paid_amount": float(lp.paid_amount),
                "balance_amount": float(lp.actual_amount) - float(lp.paid_amount),
                "payment_date": str(lp.payment_date) if lp.payment_date else None,
                "payment_mode": lp.payment_mode, "status": lp.status,
                "due_date": str(lp.due_date),
            } if lp else None
        })
    return result

@app.get("/api/guests/{guest_id}", tags=["Guests"])
def get_guest(guest_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    g = db.query(GuestDB).filter(GuestDB.id == guest_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="Guest not found")
    payments = sorted(g.payments, key=lambda p: p.payment_month, reverse=True)
    return {
        "id": g.id, "full_name": g.full_name, "phone": g.phone, "email": g.email,
        "aadhaar_number": g.aadhaar_number,
        "emergency_contact_name": g.emergency_contact_name,
        "emergency_contact_phone": g.emergency_contact_phone,
        "room_id": g.room_id, "room_number": g.room.room_number,
        "sharing_type": g.room.sharing_type, "join_date": str(g.join_date),
        "monthly_rent": float(g.monthly_rent),
        "security_deposit": float(g.security_deposit),
        "status": g.status, "notes": g.notes,
        "payments": [{
            "id": p.id, "payment_month": str(p.payment_month),
            "due_date": str(p.due_date), "actual_amount": float(p.actual_amount),
            "paid_amount": float(p.paid_amount),
            "balance_amount": float(p.actual_amount) - float(p.paid_amount),
            "payment_date": str(p.payment_date) if p.payment_date else None,
            "payment_mode": p.payment_mode, "transaction_id": p.transaction_id,
            "status": p.status, "remarks": p.remarks
        } for p in payments]
    }

@app.post("/api/guests", tags=["Guests"])
def create_guest(guest: GuestCreate, db: Session = Depends(get_db), user=Depends(get_current_user)):
    room = db.query(RoomDB).filter(RoomDB.id == guest.room_id).first()
    if not room:
        raise HTTPException(status_code=404, detail="Room not found")
    if room.occupied_count >= room.total_capacity:
        raise HTTPException(status_code=400, detail="Room is full")
    db_guest = GuestDB(**guest.dict())
    db.add(db_guest)
    room.occupied_count += 1
    db.commit()
    db.refresh(db_guest)
    return {"id": db_guest.id, "message": "Guest added successfully"}

@app.put("/api/guests/{guest_id}", tags=["Guests"])
def update_guest(guest_id: int, guest: GuestCreate, db: Session = Depends(get_db), user=Depends(get_current_user)):
    db_guest = db.query(GuestDB).filter(GuestDB.id == guest_id).first()
    if not db_guest:
        raise HTTPException(status_code=404, detail="Guest not found")
    for key, value in guest.dict().items():
        setattr(db_guest, key, value)
    db.commit()
    return {"message": "Guest updated successfully"}

@app.delete("/api/guests/{guest_id}", tags=["Guests"])
def delete_guest(guest_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    db_guest = db.query(GuestDB).filter(GuestDB.id == guest_id).first()
    if not db_guest:
        raise HTTPException(status_code=404, detail="Guest not found")
    room = db_guest.room
    room.occupied_count = max(0, room.occupied_count - 1)
    db.delete(db_guest)
    db.commit()
    return {"message": "Guest deleted"}

# ─── PAYMENT ROUTES ──────────────────────────
@app.get("/api/payments", tags=["Payments"])
def get_payments(
    guest_id: Optional[int] = None,
    status: Optional[str] = None,
    month: Optional[int] = None,
    year: Optional[int] = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user)
):
    query = db.query(PaymentDB).join(GuestDB).join(RoomDB)
    if guest_id:
        query = query.filter(PaymentDB.guest_id == guest_id)
    if status:
        query = query.filter(PaymentDB.status == status)
    if month:
        query = query.filter(extract('month', PaymentDB.payment_month) == month)
    if year:
        query = query.filter(extract('year', PaymentDB.payment_month) == year)
    payments = query.order_by(PaymentDB.payment_month.desc()).all()
    return [{
        "id": p.id, "guest_id": p.guest_id, "guest_name": p.guest.full_name,
        "room_number": p.guest.room.room_number, "sharing_type": p.guest.room.sharing_type,
        "payment_month": str(p.payment_month), "due_date": str(p.due_date),
        "actual_amount": float(p.actual_amount), "paid_amount": float(p.paid_amount),
        "balance_amount": float(p.actual_amount) - float(p.paid_amount),
        "payment_date": str(p.payment_date) if p.payment_date else None,
        "payment_mode": p.payment_mode, "transaction_id": p.transaction_id,
        "status": p.status, "remarks": p.remarks
    } for p in payments]

@app.post("/api/payments", tags=["Payments"])
def create_payment(payment: PaymentCreate, db: Session = Depends(get_db), user=Depends(get_current_user)):
    pay_status = "pending"
    if payment.paid_amount >= payment.actual_amount:
        pay_status = "paid"
    elif payment.paid_amount > 0:
        pay_status = "partial"
    elif payment.due_date < date.today():
        pay_status = "overdue"
    db_payment = PaymentDB(**payment.dict(), status=pay_status)
    db.add(db_payment)
    db.commit()
    db.refresh(db_payment)
    return {"id": db_payment.id, "message": "Payment recorded", "status": pay_status}

@app.patch("/api/payments/{payment_id}/pay", tags=["Payments"])
def record_payment(payment_id: int, update: PaymentUpdate, db: Session = Depends(get_db), user=Depends(get_current_user)):
    payment = db.query(PaymentDB).filter(PaymentDB.id == payment_id).first()
    if not payment:
        raise HTTPException(status_code=404, detail="Payment not found")
    payment.paid_amount = update.paid_amount
    if update.payment_date:
        payment.payment_date = update.payment_date
    if update.payment_mode:
        payment.payment_mode = update.payment_mode
    if update.transaction_id:
        payment.transaction_id = update.transaction_id
    if update.remarks:
        payment.remarks = update.remarks
    if float(payment.paid_amount) >= float(payment.actual_amount):
        payment.status = "paid"
    elif float(payment.paid_amount) > 0:
        payment.status = "partial"
    elif payment.due_date < date.today():
        payment.status = "overdue"
    db.commit()
    return {"message": "Payment updated",
            "balance": float(payment.actual_amount) - float(payment.paid_amount)}

@app.post("/api/payments/generate-monthly", tags=["Payments"])
def generate_monthly_payments(year: int, month: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    payment_month = date(year, month, 1)
    due_date = date(year, month, 5)
    active_guests = db.query(GuestDB).filter(GuestDB.status == 'active').all()
    created, skipped = 0, 0
    for guest in active_guests:
        existing = db.query(PaymentDB).filter(
            and_(PaymentDB.guest_id == guest.id, PaymentDB.payment_month == payment_month)
        ).first()
        if not existing:
            db_payment = PaymentDB(
                guest_id=guest.id, payment_month=payment_month, due_date=due_date,
                actual_amount=guest.monthly_rent, paid_amount=0, status='pending'
            )
            db.add(db_payment)
            created += 1
        else:
            skipped += 1
    db.commit()
    return {"created": created, "skipped": skipped,
            "message": f"Generated payments for {payment_month.strftime('%B %Y')}"}

# ─── DASHBOARD ROUTES ────────────────────────
@app.get("/api/dashboard/stats", tags=["Dashboard"])
def dashboard_stats(db: Session = Depends(get_db), user=Depends(get_current_user)):
    today = date.today()
    current_month = date(today.year, today.month, 1)
    total_guests = db.query(GuestDB).filter(GuestDB.status == 'active').count()
    total_rooms = db.query(RoomDB).filter(RoomDB.is_active == True).count()
    occupied_rooms = db.query(RoomDB).filter(RoomDB.is_active == True, RoomDB.occupied_count > 0).count()
    monthly = db.query(
        func.sum(PaymentDB.actual_amount).label('total_due'),
        func.sum(PaymentDB.paid_amount).label('total_collected')
    ).filter(PaymentDB.payment_month == current_month).first()
    overdue_count = db.query(PaymentDB).filter(PaymentDB.status == 'overdue').count()
    pending_balance = db.query(
        func.sum(PaymentDB.actual_amount - PaymentDB.paid_amount)
    ).filter(PaymentDB.status.in_(['pending', 'partial', 'overdue'])).scalar() or 0
    return {
        "total_guests": total_guests,
        "total_rooms": total_rooms,
        "occupied_rooms": occupied_rooms,
        "vacant_rooms": total_rooms - occupied_rooms,
        "total_collection_this_month": float(monthly.total_collected or 0),
        "total_due_this_month": float(monthly.total_due or 0),
        "total_pending_balance": float(pending_balance),
        "overdue_payments": overdue_count,
        "current_month": current_month.strftime("%B %Y")
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)