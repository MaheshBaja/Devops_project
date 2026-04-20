"""
database.py
-----------
MongoDB connection and helper functions using Motor (async driver).
"""

import os
from motor.motor_asyncio import AsyncIOMotorClient
from datetime import datetime

MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongo:27017")
DB_NAME = os.getenv("MONGO_DB", "ids_db")

_client: AsyncIOMotorClient = None


def get_client() -> AsyncIOMotorClient:
    """Return (or lazily create) the shared MongoDB client."""
    global _client
    if _client is None:
        _client = AsyncIOMotorClient(MONGO_URI)
    return _client


def get_db():
    """Return the IDS database handle."""
    return get_client()[DB_NAME]


# ── Collections ──────────────────────────────────────────────────────────────

async def insert_logs(logs: list[dict]) -> list:
    """Bulk-insert parsed log records; returns inserted ids."""
    if not logs:
        return []
    db = get_db()
    result = await db.logs.insert_many(logs)
    return [str(i) for i in result.inserted_ids]


async def insert_anomalies(anomalies: list[dict]) -> list:
    """Store anomaly detection results."""
    if not anomalies:
        return []
    db = get_db()
    # stamp each record
    for a in anomalies:
        a.setdefault("detected_at", datetime.utcnow().isoformat())
    result = await db.anomalies.insert_many(anomalies)
    return [str(i) for i in result.inserted_ids]


async def get_all_logs(limit: int = 500) -> list[dict]:
    """Fetch recent logs (newest first)."""
    db = get_db()
    cursor = db.logs.find({}, {"_id": 0}).sort("_id", -1).limit(limit)
    return await cursor.to_list(length=limit)


async def get_all_anomalies(limit: int = 200) -> list[dict]:
    """Fetch detected anomalies (newest first)."""
    db = get_db()
    cursor = db.anomalies.find({}, {"_id": 0}).sort("_id", -1).limit(limit)
    return await cursor.to_list(length=limit)


async def get_log_count() -> int:
    """Total number of stored log entries."""
    return await get_db().logs.count_documents({})


async def get_anomaly_count() -> int:
    """Total number of detected anomalies."""
    return await get_db().anomalies.count_documents({})


async def get_blacklisted_ips() -> list[str]:
    """Return IPs that appear in the blacklist collection."""
    db = get_db()
    cursor = db.blacklist.find({}, {"_id": 0, "ip": 1})
    docs = await cursor.to_list(length=1000)
    return [d["ip"] for d in docs]


async def add_to_blacklist(ip: str, reason: str = "anomaly") -> None:
    """Upsert an IP into the blacklist."""
    db = get_db()
    await db.blacklist.update_one(
        {"ip": ip},
        {"$set": {"ip": ip, "reason": reason, "added_at": datetime.utcnow().isoformat()}},
        upsert=True,
    )
