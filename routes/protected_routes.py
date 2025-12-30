from flask import Blueprint, request, jsonify
from bson import ObjectId
from services.token_service import verify_access_token
from db.mongo import users_collection, sessions_collection

protected_bp = Blueprint("protected", __name__)

def require_auth(f):
    """Decorator to require authentication for protected routes."""
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header:
            return jsonify({"error": "Authorization header is required"}), 401

        try:
            token = auth_header.split(" ")[1]  # Bearer <token>
        except IndexError:
            return jsonify({"error": "Invalid authorization header format"}), 401

        payload = verify_access_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401

        # Add user info to request context
        request.user_id = payload["user_id"]
        request.user_email = payload["email"]

        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

@protected_bp.route("/profile", methods=["GET"])
@require_auth
def get_profile():
    """Get current user profile."""
    user = users_collection.find_one({"_id": ObjectId(request.user_id)})
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "user_id": str(user["_id"]),
        "email": user["email"],
        "is_active": user.get("is_active", True),
        "created_at": user.get("created_at").isoformat() if user.get("created_at") else None
    }), 200

@protected_bp.route("/sessions", methods=["GET"])
@require_auth
def get_sessions():
    """Get all active sessions for the current user."""
    sessions = list(sessions_collection.find({
        "user_id": request.user_id,
        "is_active": True
    }))

    session_list = []
    for session in sessions:
        session_list.append({
            "session_id": str(session["_id"]),
            "device_info": session.get("device_info"),
            "ip_address": session.get("ip_address"),
            "created_at": session.get("created_at").isoformat() if session.get("created_at") else None,
            "expires_at": session.get("expires_at").isoformat() if session.get("expires_at") else None
        })

    return jsonify({"sessions": session_list}), 200

@protected_bp.route("/sessions/<session_id>", methods=["DELETE"])
@require_auth
def revoke_session(session_id):
    """Revoke a specific session."""
    try:
        session_obj_id = ObjectId(session_id)
    except:
        return jsonify({"error": "Invalid session ID"}), 400

    session = sessions_collection.find_one({
        "_id": session_obj_id,
        "user_id": request.user_id
    })

    if not session:
        return jsonify({"error": "Session not found"}), 404

    sessions_collection.update_one(
        {"_id": session_obj_id},
        {"$set": {"is_active": False}}
    )

    return jsonify({"message": "Session revoked successfully"}), 200

