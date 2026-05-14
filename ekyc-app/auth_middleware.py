import jwt
from functools import wraps
from flask import request, jsonify, current_app, g
from models import User, db
import os
from datetime import datetime, timedelta

JWT_SECRET = os.environ.get('JWT_SECRET_KEY', 'fallback-secret-change-me')
JWT_EXPIRY_HOURS = 24

def generate_jwt(user_id):
    """Generate JWT token for user."""
    payload = {
        'user_id': user_id,
        'exp': datetime.utcnow() + timedelta(hours=JWT_EXPIRY_HOURS),
        'iat': datetime.utcnow()
    }
    return jwt.encode(payload, JWT_SECRET, algorithm='HS256')

def decode_jwt(token):
    """Decode JWT token, return user_id or None."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return payload.get('user_id')
    except jwt.InvalidTokenError:
        return None

def get_current_user():
    """Get current user from JWT in cookie."""
    token = request.cookies.get('access_token')
    if not token:
        return None
    user_id = decode_jwt(token)
    if not user_id:
        return None
    return User.query.get(user_id)

def role_required(*roles):
    """Decorator for role-based access control."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            if not user:
                return jsonify({'error': 'Authentication required'}), 401
            if user.role not in roles:
                return jsonify({'error': 'Access denied'}), 403
            g.current_user = user
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def log_audit(user_id, action, ip_address, document_id=None, details=None):
    """Helper to log audit entries."""
    from models import AuditLog
    log = AuditLog(
        user_id=user_id,
        action=action,
        document_id=document_id,
        ip_address=ip_address,
        details=details
    )
    db.session.add(log)
    db.session.commit()