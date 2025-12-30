from datetime import datetime, timedelta
from config import Config

def create_otp(user_id, otp_type="login", ip_address=None):
    """
    Create an OTP document.
    
    Args:
        user_id: User ID for whom OTP is generated
        otp_type: Type of OTP ('login' or 'password_reset')
        ip_address: IP address from which OTP was requested
    
    Returns:
        dict: OTP document structure
    """
    return {
        "user_id": user_id,
        "otp_type": otp_type,
        "ip_address": ip_address,
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES),
        "is_used": False,
        "attempts": 0
    }

