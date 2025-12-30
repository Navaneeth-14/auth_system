from pymongo import MongoClient
from config import Config

client = MongoClient(Config.MONGO_URI)
db = client[Config.DB_NAME]

users_collection = db["users"]
sessions_collection = db["sessions"]
otp_collection = db["otps"]
audit_log_collection = db["audit_logs"]

otp_collection.create_index("expires_at", expireAfterSeconds=0)
