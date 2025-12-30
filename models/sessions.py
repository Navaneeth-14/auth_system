from datetime import datetime, timedelta

def create_session(user_id, refresh_token_hash, device_info, ip_address):
    return {
        "user_id": user_id,
        "refresh_token_hash": refresh_token_hash,
        "device_info": device_info,
        "ip_address": ip_address,
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(days=30),
        "is_active": True
    }
