import jwt
from datetime import datetime, timedelta
from config import Config
from utils.security import hash_password
import secrets

def generate_access_token(user_id, email):
    """
    Generate a short-lived JWT access token.
    
    Args:
        user_id: User ID
        email: User email
    
    Returns:
        str: JWT access token
    """
    now = datetime.utcnow()
    payload = {
        "user_id": str(user_id),
        "email": email,
        "type": "access",
        "exp": int((now + Config.JWT_ACCESS_TOKEN_EXPIRES).timestamp()),
        "iat": int(now.timestamp())
    }
    return jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm="HS256")

def generate_refresh_token():
    """
    Generate a long-lived refresh token (random string, stored hashed in DB).
    
    Returns:
        str: Plain refresh token (should be hashed before storing)
    """
    return secrets.token_urlsafe(32)

def hash_refresh_token(token):
    """
    Hash a refresh token for storage.
    
    Args:
        token: Plain refresh token
    
    Returns:
        str: Hashed refresh token
    """
    return hash_password(token)

def verify_access_token(token):
    """
    Verify and decode an access token.
    
    Args:
        token: JWT access token
    
    Returns:
        dict: Decoded token payload or None if invalid
    """
    try:
        payload = jwt.decode(token, Config.JWT_SECRET_KEY, algorithms=["HS256"])
        if payload.get("type") != "access":
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def verify_refresh_token(plain_token, hashed_token):
    """
    Verify a refresh token against its hash.
    
    Args:
        plain_token: Plain refresh token
        hashed_token: Hashed refresh token from database
    
    Returns:
        bool: True if token matches
    """
    from utils.security import verify_password
    return verify_password(plain_token, hashed_token)

