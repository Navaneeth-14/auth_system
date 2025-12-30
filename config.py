import os
from datetime import timedelta

class Config:
    # Flask Configuration
    SECRET_KEY = os.getenv("SECRET_KEY", "super-secret-key-change-in-production")
    
    # MongoDB Configuration
    MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
    DB_NAME = os.getenv("DB_NAME", "auth_system")
    
    # JWT Configuration
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", SECRET_KEY)
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)  
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)  
    
    # OTP Configuration
    OTP_LENGTH = 6
    OTP_EXPIRY_MINUTES = 10
    OTP_RATE_LIMIT_PER_HOUR = 5  # Max OTP requests per hour per user
    
    # Risk Engine Configuration
    RISK_SCORE_THRESHOLD_LOW = 30
    RISK_SCORE_THRESHOLD_MEDIUM = 60
    RISK_SCORE_THRESHOLD_HIGH = 90
    
    # Account Lock Configuration
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    ACCOUNT_LOCK_DURATION_MINUTES = 30
    
    # Session Configuration
    SESSION_EXPIRY_DAYS = 30
