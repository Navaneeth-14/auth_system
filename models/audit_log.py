from datetime import datetime

def create_audit_log(action, user_id=None, ip_address=None, device_info=None, 
                     status="success", details=None, risk_level=None):
    """
    Create an audit log entry.
    
    Args:
        action: Action performed (e.g., 'login', 'logout', 'otp_generated', 'account_locked')
        user_id: User ID (if applicable)
        ip_address: IP address of the request
        device_info: Device information
        status: Status of the action ('success', 'failure', 'blocked')
        details: Additional details about the action
        risk_level: Risk level if applicable ('LOW', 'MEDIUM', 'HIGH')
    
    Returns:
        dict: Audit log document structure
    """
    return {
        "action": action,
        "user_id": user_id,
        "ip_address": ip_address,
        "device_info": device_info,
        "status": status,
        "details": details,
        "risk_level": risk_level,
        "timestamp": datetime.utcnow()
    }

