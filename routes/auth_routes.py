from flask import Blueprint, request, jsonify
from bson import ObjectId
from datetime import datetime
from utils.security import hash_password, verify_password
from models.user import create_user
from models.sessions import create_session
from models.audit_log import create_audit_log
from db.mongo import users_collection, sessions_collection, audit_log_collection
from services.token_service import (
    generate_access_token, generate_refresh_token, hash_refresh_token,
    verify_refresh_token, verify_access_token
)
from services.otp_service import create_and_store_otp, verify_otp, get_otp_rate_limit_status
from services.risk_engine import (
    evaluate_risk, lock_account, increment_failed_login_attempts,
    reset_failed_login_attempts
)

auth_bp = Blueprint("auth", __name__)

def get_device_info():
    """Extract device information from request headers."""
    return {
        "user_agent": request.headers.get("User-Agent", "Unknown"),
        "device_id": request.headers.get("X-Device-ID", "Unknown")
    }

def get_ip_address():
    """Extract IP address from request."""
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0].strip()
    return request.remote_addr

@auth_bp.route("/register", methods=["POST"])
def register():
    """User registration endpoint."""
    data = request.json

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    # Check if user already exists
    if users_collection.find_one({"email": email}):
        return jsonify({"error": "User already exists"}), 409

    password_hash = hash_password(password)
    user = create_user(email, password_hash)

    result = users_collection.insert_one(user)
    user_id = result.inserted_id

    # Log registration
    audit_log_collection.insert_one(create_audit_log(
        action="register",
        user_id=str(user_id),
        ip_address=get_ip_address(),
        device_info=get_device_info(),
        status="success"
    ))

    return jsonify({"message": "User registered successfully"}), 201

@auth_bp.route("/login", methods=["POST"])
def login():
    """Login endpoint with risk evaluation and OTP support."""
    data = request.json

    email = data.get("email")
    password = data.get("password")
    otp = data.get("otp")  # Optional OTP for medium/high risk logins

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    # Find user
    user = users_collection.find_one({"email": email})
    if not user:
        audit_log_collection.insert_one(create_audit_log(
            action="login",
            ip_address=get_ip_address(),
            device_info=get_device_info(),
            status="failure",
            details="User not found"
        ))
        return jsonify({"error": "Invalid credentials"}), 401

    user_id = user["_id"]
    ip_address = get_ip_address()
    device_info = get_device_info()

    # Check if account is locked
    if user.get("is_locked", False):
        lock_until = user.get("locked_until")
        if lock_until and datetime.utcnow() < lock_until:
            audit_log_collection.insert_one(create_audit_log(
                action="login",
                user_id=str(user_id),
                ip_address=ip_address,
                device_info=device_info,
                status="blocked",
                details="Account is locked"
            ))
            return jsonify({"error": "Account is temporarily locked"}), 403

    # Verify password
    if not verify_password(password, user["password_hash"]):
        increment_failed_login_attempts(user_id)
        audit_log_collection.insert_one(create_audit_log(
            action="login",
            user_id=str(user_id),
            ip_address=ip_address,
            device_info=device_info,
            status="failure",
            details="Invalid password"
        ))
        return jsonify({"error": "Invalid credentials"}), 401

    # Evaluate risk
    risk_evaluation = evaluate_risk(user_id, ip_address, device_info)

    # Handle HIGH risk - block login
    if risk_evaluation["level"] == "HIGH":
        lock_account(user_id)
        audit_log_collection.insert_one(create_audit_log(
            action="account_locked",
            user_id=str(user_id),
            ip_address=ip_address,
            device_info=device_info,
            status="blocked",
            risk_level="HIGH",
            details=f"High risk login attempt: {', '.join(risk_evaluation['reasons'])}"
        ))
        return jsonify({
            "error": "Login blocked due to security concerns",
            "risk_level": "HIGH",
            "reasons": risk_evaluation["reasons"]
        }), 403

    # Handle MEDIUM risk - require OTP
    if risk_evaluation["level"] == "MEDIUM":
        if not otp:
            # Generate and return OTP
            otp_code, otp_doc = create_and_store_otp(user_id, "login", ip_address)
            if not otp_code:
                is_limited, remaining = get_otp_rate_limit_status(user_id)
                return jsonify({
                    "error": "OTP rate limit exceeded",
                    "requires_otp": True,
                    "risk_level": "MEDIUM",
                    "remaining_requests": remaining
                }), 429

            audit_log_collection.insert_one(create_audit_log(
                action="otp_generated",
                user_id=str(user_id),
                ip_address=ip_address,
                device_info=device_info,
                status="success",
                risk_level="MEDIUM"
            ))

            return jsonify({
                "message": "OTP required for login",
                "requires_otp": True,
                "risk_level": "MEDIUM",
                "reasons": risk_evaluation["reasons"],
                "otp": otp_code  # In production, send via email/SMS
            }), 200

        # Verify OTP
        if not verify_otp(user_id, otp, "login"):
            audit_log_collection.insert_one(create_audit_log(
                action="otp_verification",
                user_id=str(user_id),
                ip_address=ip_address,
                device_info=device_info,
                status="failure",
                details="Invalid OTP"
            ))
            return jsonify({"error": "Invalid OTP"}), 401

    # LOW risk or OTP verified - proceed with login
    reset_failed_login_attempts(user_id)

    # Generate tokens
    access_token = generate_access_token(str(user_id), email)
    refresh_token = generate_refresh_token()
    refresh_token_hash = hash_refresh_token(refresh_token)

    # Create session
    session = create_session(str(user_id), refresh_token_hash, device_info, ip_address)
    sessions_collection.insert_one(session)

    # Log successful login
    audit_log_collection.insert_one(create_audit_log(
        action="login",
        user_id=str(user_id),
        ip_address=ip_address,
        device_info=device_info,
        status="success",
        risk_level=risk_evaluation["level"]
    ))

    return jsonify({
        "message": "Login successful",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "risk_level": risk_evaluation["level"]
    }), 200

@auth_bp.route("/refresh", methods=["POST"])
def refresh_token():
    """Refresh access token using refresh token."""
    data = request.json

    refresh_token = data.get("refresh_token")
    if not refresh_token:
        return jsonify({"error": "Refresh token is required"}), 400

    # Find session with matching refresh token
    sessions = list(sessions_collection.find({
        "is_active": True,
        "expires_at": {"$gt": datetime.utcnow()}
    }))

    session = None
    for sess in sessions:
        if verify_refresh_token(refresh_token, sess["refresh_token_hash"]):
            session = sess
            break

    if not session:
        return jsonify({"error": "Invalid or expired refresh token"}), 401

    # Get user
    user = users_collection.find_one({"_id": ObjectId(session["user_id"])})
    if not user or not user.get("is_active", True):
        return jsonify({"error": "User not found or inactive"}), 401

    # Generate new access token
    access_token = generate_access_token(session["user_id"], user["email"])

    return jsonify({
        "access_token": access_token
    }), 200

@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Logout endpoint - revoke session."""
    data = request.json
    refresh_token = data.get("refresh_token")

    if not refresh_token:
        return jsonify({"error": "Refresh token is required"}), 400

    # Find and deactivate session
    sessions = list(sessions_collection.find({"is_active": True}))
    session = None
    for sess in sessions:
        if verify_refresh_token(refresh_token, sess["refresh_token_hash"]):
            session = sess
            break

    if session:
        sessions_collection.update_one(
            {"_id": session["_id"]},
            {"$set": {"is_active": False}}
        )

        audit_log_collection.insert_one(create_audit_log(
            action="logout",
            user_id=session["user_id"],
            ip_address=get_ip_address(),
            device_info=get_device_info(),
            status="success"
        ))

    return jsonify({"message": "Logged out successfully"}), 200

@auth_bp.route("/request-otp", methods=["POST"])
def request_otp():
    """Request OTP for password reset or login."""
    data = request.json

    email = data.get("email")
    otp_type = data.get("otp_type", "password_reset")  # 'login' or 'password_reset'

    if not email:
        return jsonify({"error": "Email is required"}), 400

    user = users_collection.find_one({"email": email})
    if not user:
        # Don't reveal if user exists for security
        return jsonify({"message": "If the email exists, an OTP has been sent"}), 200

    user_id = user["_id"]
    ip_address = get_ip_address()

    # Generate OTP
    otp_code, otp_doc = create_and_store_otp(user_id, otp_type, ip_address)
    if not otp_code:
        is_limited, remaining = get_otp_rate_limit_status(user_id)
        return jsonify({
            "error": "OTP rate limit exceeded",
            "remaining_requests": remaining
        }), 429

    audit_log_collection.insert_one(create_audit_log(
        action="otp_generated",
        user_id=str(user_id),
        ip_address=ip_address,
        device_info=get_device_info(),
        status="success",
        details=f"OTP type: {otp_type}"
    ))

    return jsonify({
        "message": "OTP generated successfully",
        "otp": otp_code  # In production, send via email/SMS
    }), 200

@auth_bp.route("/verify-otp", methods=["POST"])
def verify_otp_endpoint():
    """Verify OTP endpoint."""
    data = request.json

    email = data.get("email")
    otp = data.get("otp")
    otp_type = data.get("otp_type", "password_reset")

    if not email or not otp:
        return jsonify({"error": "Email and OTP are required"}), 400

    user = users_collection.find_one({"email": email})
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    user_id = user["_id"]

    if verify_otp(user_id, otp, otp_type):
        audit_log_collection.insert_one(create_audit_log(
            action="otp_verification",
            user_id=str(user_id),
            ip_address=get_ip_address(),
            device_info=get_device_info(),
            status="success",
            details=f"OTP type: {otp_type}"
        ))
        return jsonify({"message": "OTP verified successfully"}), 200
    else:
        audit_log_collection.insert_one(create_audit_log(
            action="otp_verification",
            user_id=str(user_id),
            ip_address=get_ip_address(),
            device_info=get_device_info(),
            status="failure",
            details="Invalid OTP"
        ))
        return jsonify({"error": "Invalid or expired OTP"}), 401
