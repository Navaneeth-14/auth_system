import secrets
from datetime import datetime, timedelta
from config import Config
from db.mongo import otp_collection
from models.otp import create_otp
from utils.security import hash_password, verify_password

def generate_otp():
    """
    Generate a random 6-digit OTP.
    
    Returns:
        str: 6-digit OTP string
    """
    return str(secrets.randbelow(10**Config.OTP_LENGTH)).zfill(Config.OTP_LENGTH)

def create_and_store_otp(user_id, otp_type="login", ip_address=None):
    """
    Create and store an OTP in the database.
    
    Args:
        user_id: User ID
        otp_type: Type of OTP ('login' or 'password_reset')
        ip_address: IP address of the request
    
    Returns:
        tuple: (otp_code, otp_document) or (None, None) if rate limited
    """
    # Check rate limiting
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent_otps = otp_collection.count_documents({
        "user_id": user_id,
        "created_at": {"$gte": one_hour_ago}
    })
    
    if recent_otps >= Config.OTP_RATE_LIMIT_PER_HOUR:
        return None, None
    
    # Generate OTP
    otp_code = generate_otp()
    otp_doc = create_otp(user_id, otp_type, ip_address)
    # Hash the OTP for secure storage (using bcrypt for consistency)
    # Note: In production, consider using a faster hash for OTPs since they're short-lived
    otp_doc["otp_hash"] = hash_password(otp_code)
    
    # Store in database (TTL index will auto-delete expired ones)
    otp_collection.insert_one(otp_doc)
    
    return otp_code, otp_doc

def verify_otp(user_id, otp_code, otp_type="login"):
    """
    Verify an OTP code.
    
    Args:
        user_id: User ID
        otp_code: OTP code to verify
        otp_type: Type of OTP to verify
    
    Returns:
        bool: True if OTP is valid, False otherwise
    """
    # Find active, unused OTP
    otp_doc = otp_collection.find_one({
        "user_id": user_id,
        "otp_type": otp_type,
        "is_used": False,
        "expires_at": {"$gt": datetime.utcnow()}
    })
    
    if not otp_doc:
        return False
    
    # Verify OTP code using hash comparison
    otp_hash = otp_doc.get("otp_hash")
    if not otp_hash:
        return False
    
    if not verify_password(otp_code, otp_hash):
        # Increment attempts
        otp_collection.update_one(
            {"_id": otp_doc["_id"]},
            {"$inc": {"attempts": 1}}
        )
        return False
    
    # Mark OTP as used
    otp_collection.update_one(
        {"_id": otp_doc["_id"]},
        {"$set": {"is_used": True}}
    )
    
    return True

def get_otp_rate_limit_status(user_id):
    """
    Check if user has exceeded OTP rate limit.
    
    Args:
        user_id: User ID
    
    Returns:
        tuple: (is_limited, remaining_requests)
    """
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent_otps = otp_collection.count_documents({
        "user_id": user_id,
        "created_at": {"$gte": one_hour_ago}
    })
    
    remaining = max(0, Config.OTP_RATE_LIMIT_PER_HOUR - recent_otps)
    is_limited = recent_otps >= Config.OTP_RATE_LIMIT_PER_HOUR
    
    return is_limited, remaining

