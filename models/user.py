from datetime import datetime

def create_user(email, password_hash):
    """
    Create a user document.
    
    Args:
        email: User email
        password_hash: Hashed password
    
    Returns:
        dict: User document structure
    """
    return {
        "email": email,
        "password_hash": password_hash,
        "is_active": True,
        "is_locked": False,
        "locked_until": None,
        "failed_login_attempts": 0,
        "created_at": datetime.utcnow()
    }
