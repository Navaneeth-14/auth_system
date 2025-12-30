# API Testing Guide

This guide shows you how to test and verify the Authentication Service is working correctly.

## Prerequisites

1. Make sure MongoDB is running
2. Start the Flask application:
   ```bash
   python app.py
   ```
   You should see: `Running on http://0.0.0.0:5000`

## Quick Test Script

The easiest way to test is using the provided test script:

```bash
python test_api.py
```

This will automatically test all endpoints and show you the results.

## Manual Testing

### Option 1: Using cURL (Command Line)

#### 1. Health Check
```bash
curl http://localhost:5000/health
```

Expected response:
```json
{"status": "healthy", "service": "auth-system"}
```

#### 2. Register a User
```bash
curl -X POST http://localhost:5000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "password": "TestPassword123!"}'
```

Expected response:
```json
{"message": "User registered successfully"}
```

#### 3. Login
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "password": "TestPassword123!"}'
```

Expected response:
```json
{
  "message": "Login successful",
  "access_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "refresh_token": "abc123...",
  "risk_level": "LOW"
}
```

**Save the `access_token` and `refresh_token` for next steps!**

#### 4. Get User Profile (Protected Route)
```bash
curl -X GET http://localhost:5000/api/profile \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE"
```

#### 5. Get Active Sessions
```bash
curl -X GET http://localhost:5000/api/sessions \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE"
```

#### 6. Refresh Access Token
```bash
curl -X POST http://localhost:5000/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "YOUR_REFRESH_TOKEN_HERE"}'
```

#### 7. Request OTP
```bash
curl -X POST http://localhost:5000/api/auth/request-otp \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "otp_type": "password_reset"}'
```

#### 8. Verify OTP
```bash
curl -X POST http://localhost:5000/api/auth/verify-otp \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "otp": "123456", "otp_type": "password_reset"}'
```

#### 9. Logout
```bash
curl -X POST http://localhost:5000/api/auth/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "YOUR_REFRESH_TOKEN_HERE"}'
```

### Option 2: Using Python Requests

```python
import requests

BASE_URL = "http://localhost:5000"

# Register
response = requests.post(
    f"{BASE_URL}/api/auth/register",
    json={"email": "test@example.com", "password": "TestPassword123!"}
)
print(response.json())

# Login
response = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={"email": "test@example.com", "password": "TestPassword123!"}
)
data = response.json()
access_token = data["access_token"]

# Get Profile
response = requests.get(
    f"{BASE_URL}/api/profile",
    headers={"Authorization": f"Bearer {access_token}"}
)
print(response.json())
```

### Option 3: Using Postman

1. **Create a new Collection** called "Auth Service"

2. **Add requests:**
   - `POST /api/auth/register`
   - `POST /api/auth/login`
   - `GET /api/profile` (add Authorization header: `Bearer {{access_token}}`)
   - `GET /api/sessions` (add Authorization header)
   - `POST /api/auth/refresh`
   - `POST /api/auth/logout`

3. **Set up environment variables:**
   - `base_url`: `http://localhost:5000`
   - `access_token`: (set from login response)
   - `refresh_token`: (set from login response)

## Testing Risk Engine

To test the risk evaluation engine, try logging in with:

1. **New Device/IP** - Use a different device or change your IP
2. **Failed Attempts** - Try wrong password 3+ times
3. **Unusual Time** - Login between midnight and 6 AM

Expected behaviors:
- **LOW risk**: Direct login, no OTP required
- **MEDIUM risk**: OTP required, check response for `"requires_otp": true`
- **HIGH risk**: Account temporarily locked

## Testing OTP Rate Limiting

Try requesting OTP more than 5 times in an hour:
```bash
# Run this 6 times quickly
curl -X POST http://localhost:5000/api/auth/request-otp \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "otp_type": "password_reset"}'
```

Expected: After 5 requests, you'll get a 429 (Too Many Requests) error.

## Verifying Database

You can also verify data in MongoDB:

```javascript
// Connect to MongoDB
use auth_system

// Check users
db.users.find().pretty()

// Check sessions
db.sessions.find().pretty()

// Check OTPs
db.otps.find().pretty()

// Check audit logs
db.audit_logs.find().pretty()
```

## Common Issues

1. **Connection Error**: Make sure Flask app is running
2. **MongoDB Error**: Ensure MongoDB is running on localhost:27017
3. **401 Unauthorized**: Check if access token is valid and not expired
4. **429 Rate Limit**: Wait an hour or clear OTP collection in MongoDB

## Expected Test Results

✅ All endpoints should return appropriate status codes:
- `200` - Success
- `201` - Created
- `400` - Bad Request (missing fields)
- `401` - Unauthorized (invalid credentials/token)
- `403` - Forbidden (account locked)
- `404` - Not Found
- `409` - Conflict (duplicate registration)
- `429` - Too Many Requests (rate limited)

