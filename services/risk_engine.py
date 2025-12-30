from datetime import datetime, timedelta
from bson import ObjectId
from config import Config
from db.mongo import users_collection, sessions_collection, audit_log_collection

def _normalize_user_id(user_id):
    """Convert user_id to ObjectId if it's a string."""
    if isinstance(user_id, str):
        try:
            return ObjectId(user_id)
        except:
            return user_id
    return user_id

def evaluate_risk(user_id, ip_address, device_info, login_time=None):
    """
    Evaluate risk level for a login attempt using rule-based AI.
    
    Args:
        user_id: User ID
        ip_address: IP address of the login attempt
        device_info: Device information (user agent, device ID, etc.)
        login_time: Time of login attempt (defaults to now)
    
    Returns:
        dict: Risk evaluation result with score, level, and reasons
    """
    if login_time is None:
        login_time = datetime.utcnow()
    
    # Normalize user_id to ObjectId
    user_id_obj = _normalize_user_id(user_id)
    
    risk_score = 0
    risk_reasons = []
    
    # Get user's existing sessions and history
    user = users_collection.find_one({"_id": user_id_obj})
    if not user:
        return {
            "score": 100,
            "level": "HIGH",
            "reasons": ["User not found"]
        }
    
    # Sessions store user_id as string, so use string for comparison
    user_id_str = str(user_id_obj)
    existing_sessions = list(sessions_collection.find({
        "user_id": user_id_str,
        "is_active": True
    }))
    
    # Check 1: New device (check if device_info matches any existing session)
    is_new_device = True
    if existing_sessions:
        for session in existing_sessions:
            if session.get("device_info") == device_info:
                is_new_device = False
                break
    
    if is_new_device:
        risk_score += 30
        risk_reasons.append("New device detected")
    
    # Check 2: New IP address
    is_new_ip = True
    if existing_sessions:
        for session in existing_sessions:
            if session.get("ip_address") == ip_address:
                is_new_ip = False
                break
    
    if is_new_ip:
        risk_score += 25
        risk_reasons.append("New IP address detected")
    
    # Check 3: Multiple failed login attempts
    one_hour_ago = login_time - timedelta(hours=1)
    failed_attempts = audit_log_collection.count_documents({
        "user_id": user_id_str,
        "action": "login",
        "status": "failure",
        "timestamp": {"$gte": one_hour_ago}
    })
    
    if failed_attempts >= 3:
        risk_score += 35
        risk_reasons.append(f"{failed_attempts} failed login attempts in the last hour")
    elif failed_attempts >= 1:
        risk_score += 15
        risk_reasons.append(f"{failed_attempts} recent failed login attempt(s)")
    
    # Check 4: Unusual login time (if user has previous successful logins)
    if existing_sessions:
        # Get user's typical login hours (simplified: check if login is outside 6 AM - 11 PM)
        hour = login_time.hour
        if hour < 6 or hour > 23:
            risk_score += 20
            risk_reasons.append("Unusual login time detected")
    
    # Check 5: Account lock status
    if user.get("is_locked", False):
        lock_until = user.get("locked_until")
        if lock_until and datetime.utcnow() < lock_until:
            return {
                "score": 100,
                "level": "HIGH",
                "reasons": ["Account is temporarily locked"]
            }
    
    # Determine risk level
    if risk_score >= Config.RISK_SCORE_THRESHOLD_HIGH:
        risk_level = "HIGH"
    elif risk_score >= Config.RISK_SCORE_THRESHOLD_MEDIUM:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    
    return {
        "score": risk_score,
        "level": risk_level,
        "reasons": risk_reasons
    }

def lock_account(user_id, duration_minutes=None):
    """
    Lock a user account temporarily.
    
    Args:
        user_id: User ID
        duration_minutes: Lock duration in minutes (defaults to config value)
    
    Returns:
        bool: True if account was locked
    """
    user_id_obj = _normalize_user_id(user_id)
    
    if duration_minutes is None:
        duration_minutes = Config.ACCOUNT_LOCK_DURATION_MINUTES
    
    locked_until = datetime.utcnow() + timedelta(minutes=duration_minutes)
    
    users_collection.update_one(
        {"_id": user_id_obj},
        {
            "$set": {
                "is_locked": True,
                "locked_until": locked_until
            }
        }
    )
    
    return True

def unlock_account(user_id):
    """
    Unlock a user account.
    
    Args:
        user_id: User ID
    
    Returns:
        bool: True if account was unlocked
    """
    user_id_obj = _normalize_user_id(user_id)
    
    users_collection.update_one(
        {"_id": user_id_obj},
        {
            "$set": {
                "is_locked": False,
                "locked_until": None
            }
        }
    )
    
    return True

def increment_failed_login_attempts(user_id):
    """
    Increment failed login attempts and lock account if threshold reached.
    
    Args:
        user_id: User ID
    
    Returns:
        bool: True if account was locked
    """
    user_id_obj = _normalize_user_id(user_id)
    
    user = users_collection.find_one({"_id": user_id_obj})
    if not user:
        return False
    
    failed_count = user.get("failed_login_attempts", 0) + 1
    
    users_collection.update_one(
        {"_id": user_id_obj},
        {"$set": {"failed_login_attempts": failed_count}}
    )
    
    if failed_count >= Config.MAX_FAILED_LOGIN_ATTEMPTS:
        lock_account(user_id)
        return True
    
    return False

def reset_failed_login_attempts(user_id):
    """
    Reset failed login attempts counter.
    
    Args:
        user_id: User ID
    """
    user_id_obj = _normalize_user_id(user_id)
    
    users_collection.update_one(
        {"_id": user_id_obj},
        {"$set": {"failed_login_attempts": 0}}
    )

