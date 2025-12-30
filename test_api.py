import requests
import json
from datetime import datetime

# Base URL - adjust if your server is running on a different port/host
BASE_URL = "http://localhost:5000"
AUTH_BASE = f"{BASE_URL}/api/auth"
API_BASE = f"{BASE_URL}/api"

def print_response(title, response):
    """Pretty print API response."""
    print(f"\n{'='*60}")
    print(f"{title}")
    print(f"{'='*60}")
    print(f"Status Code: {response.status_code}")
    try:
        print(f"Response: {json.dumps(response.json(), indent=2)}")
    except:
        print(f"Response: {response.text}")
    print(f"{'='*60}\n")

def test_health_check():
    """Test health check endpoint."""
    print("\n🔍 Testing Health Check...")
    response = requests.get(f"{BASE_URL}/health")
    print_response("Health Check", response)
    return response.status_code == 200

def test_register():
    """Test user registration."""
    print("\n📝 Testing User Registration...")
    # Generate unique email for testing
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    email = f"testuser_{timestamp}@example.com"
    password = "TestPassword123!"
    
    data = {
        "email": email,
        "password": password
    }
    
    response = requests.post(f"{AUTH_BASE}/register", json=data)
    print_response("User Registration", response)
    
    if response.status_code == 201:
        print(f"✅ Registration successful! Email: {email}")
        return email, password
    else:
        print("❌ Registration failed!")
        return None, None

def test_register_duplicate(email):
    """Test duplicate registration."""
    print("\n🔄 Testing Duplicate Registration...")
    data = {
        "email": email,
        "password": "AnotherPassword123!"
    }
    
    response = requests.post(f"{AUTH_BASE}/register", json=data)
    print_response("Duplicate Registration (should fail)", response)
    return response.status_code == 409

def test_login(email, password):
    """Test login endpoint."""
    print("\n🔐 Testing Login...")
    data = {
        "email": email,
        "password": password
    }
    
    response = requests.post(f"{AUTH_BASE}/login", json=data)
    print_response("Login", response)
    
    if response.status_code == 200:
        result = response.json()
        access_token = result.get("access_token")
        refresh_token = result.get("refresh_token")
        risk_level = result.get("risk_level", "N/A")
        print(f"✅ Login successful! Risk Level: {risk_level}")
        print(f"📋 Access Token: {access_token[:50]}...")
        print(f"📋 Refresh Token: {refresh_token[:50]}...")
        return access_token, refresh_token
    else:
        print("❌ Login failed!")
        return None, None

def test_login_wrong_password(email):
    """Test login with wrong password."""
    print("\n❌ Testing Login with Wrong Password...")
    data = {
        "email": email,
        "password": "WrongPassword123!"
    }
    
    response = requests.post(f"{AUTH_BASE}/login", json=data)
    print_response("Login with Wrong Password (should fail)", response)
    return response.status_code == 401

def test_refresh_token(refresh_token):
    """Test token refresh."""
    print("\n🔄 Testing Token Refresh...")
    data = {
        "refresh_token": refresh_token
    }
    
    response = requests.post(f"{AUTH_BASE}/refresh", json=data)
    print_response("Token Refresh", response)
    
    if response.status_code == 200:
        new_access_token = response.json().get("access_token")
        print(f"✅ Token refresh successful!")
        print(f"📋 New Access Token: {new_access_token[:50]}...")
        return new_access_token
    else:
        print("❌ Token refresh failed!")
        return None

def test_get_profile(access_token):
    """Test getting user profile."""
    print("\n👤 Testing Get Profile...")
    headers = {
        "Authorization": f"Bearer {access_token}"
    }
    
    response = requests.get(f"{API_BASE}/profile", headers=headers)
    print_response("Get Profile", response)
    return response.status_code == 200

def test_get_sessions(access_token):
    """Test getting user sessions."""
    print("\n📱 Testing Get Sessions...")
    headers = {
        "Authorization": f"Bearer {access_token}"
    }
    
    response = requests.get(f"{API_BASE}/sessions", headers=headers)
    print_response("Get Sessions", response)
    return response.status_code == 200

def test_request_otp(email):
    """Test requesting OTP."""
    print("\n📧 Testing Request OTP...")
    data = {
        "email": email,
        "otp_type": "password_reset"
    }
    
    response = requests.post(f"{AUTH_BASE}/request-otp", json=data)
    print_response("Request OTP", response)
    
    if response.status_code == 200:
        result = response.json()
        otp = result.get("otp")
        print(f"✅ OTP generated: {otp}")
        return otp
    else:
        print("❌ OTP request failed!")
        return None

def test_verify_otp(email, otp):
    """Test verifying OTP."""
    print("\n✅ Testing Verify OTP...")
    data = {
        "email": email,
        "otp": otp,
        "otp_type": "password_reset"
    }
    
    response = requests.post(f"{AUTH_BASE}/verify-otp", json=data)
    print_response("Verify OTP", response)
    return response.status_code == 200

def test_logout(refresh_token):
    """Test logout."""
    print("\n🚪 Testing Logout...")
    data = {
        "refresh_token": refresh_token
    }
    
    response = requests.post(f"{AUTH_BASE}/logout", json=data)
    print_response("Logout", response)
    return response.status_code == 200

def test_protected_without_token():
    """Test accessing protected route without token."""
    print("\n🔒 Testing Protected Route Without Token...")
    response = requests.get(f"{API_BASE}/profile")
    print_response("Protected Route Without Token (should fail)", response)
    return response.status_code == 401

def main():
    """Run all tests."""
    print("\n" + "="*60)
    print("🧪 AUTHENTICATION SERVICE API TEST SUITE")
    print("="*60)
    
    # Test 1: Health Check
    if not test_health_check():
        print("❌ Health check failed! Is the server running?")
        return
    
    # Test 2: Register
    email, password = test_register()
    if not email:
        print("❌ Registration failed! Cannot continue tests.")
        return
    
    # Test 3: Duplicate Registration
    test_register_duplicate(email)
    
    # Test 4: Login
    access_token, refresh_token = test_login(email, password)
    if not access_token:
        print("❌ Login failed! Cannot continue tests.")
        return
    
    # Test 5: Wrong Password
    test_login_wrong_password(email)
    
    # Test 6: Get Profile (Protected)
    test_get_profile(access_token)
    
    # Test 7: Get Sessions
    test_get_sessions(access_token)
    
    # Test 8: Request OTP
    otp = test_request_otp(email)
    
    # Test 9: Verify OTP
    if otp:
        test_verify_otp(email, otp)
    
    # Test 10: Refresh Token
    new_access_token = test_refresh_token(refresh_token)
    if new_access_token:
        # Test 11: Use new access token
        test_get_profile(new_access_token)
    
    # Test 12: Protected Route Without Token
    test_protected_without_token()
    
    # Test 13: Logout
    test_logout(refresh_token)
    
    print("\n" + "="*60)
    print("✅ TEST SUITE COMPLETED")
    print("="*60)
    print(f"\nTest Account Created:")
    print(f"  Email: {email}")
    print(f"  Password: {password}")
    print(f"\nYou can use these credentials to test manually!")

if __name__ == "__main__":
    try:
        main()
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Cannot connect to the server!")
        print("   Make sure the Flask app is running on http://localhost:5000")
        print("   Run: python app.py")
    except Exception as e:
        print(f"\n❌ ERROR: {str(e)}")
        import traceback
        traceback.print_exc()

