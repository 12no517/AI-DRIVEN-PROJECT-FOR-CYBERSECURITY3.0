"""
MongoDB Storage Module (OPTIONAL)
Team: The Cyber Squad
File 4: mongodb_storage.py - Database storage for threats
NOTE: This file is optional. The system works without MongoDB.
"""

import logging
from datetime import datetime, timedelta
from typing import Dict, List

logger = logging.getLogger(__name__)

# Try to import pymongo, but work without it
try:
    from pymongo import MongoClient, DESCENDING
    MONGO_AVAILABLE = True
except ImportError:
    MONGO_AVAILABLE = False
    logger.warning("pymongo not installed. Database storage disabled.")
    logger.warning("Install with: pip install pymongo")


class ThreatDatabase:
    """MongoDB interface for threat data"""
    
    def __init__(self, connection_string: str = "mongodb://localhost:27017/"):
        if not MONGO_AVAILABLE:
            logger.warning("MongoDB storage not available")
            self.connected = False
            return
        
        try:
            self.client = MongoClient(connection_string, serverSelectionTimeoutMS=2000)
            self.client.server_info()  # Test connection
            self.db = self.client['threat_intelligence']
            
            self.threats = self.db['threats']
            self.alerts = self.db['alerts']
            self.blocked_ips = self.db['blocked_ips']
            
            self._create_indexes()
            self.connected = True
            logger.info("✓ MongoDB connected")
        
        except Exception as e:
            logger.warning(f"MongoDB not available: {e}")
            self.connected = False
    
    def _create_indexes(self):
        """Create database indexes"""
        try:
            self.threats.create_index([('timestamp', DESCENDING)])
            self.threats.create_index([('source_ip', 1)])
            self.blocked_ips.create_index([('ip', 1)], unique=True)
        except Exception as e:
            logger.error(f"Index creation failed: {e}")
    
    def store_threat(self, threat_dict: Dict) -> str:
        """Store threat"""
        if not self.connected:
            return None
        
        try:
            result = self.threats.insert_one(threat_dict)
            return str(result.inserted_id)
        except Exception as e:
            logger.error(f"Store threat failed: {e}")
            return None
    
    def block_ip(self, ip: str, reason: str) -> bool:
        """Block IP"""
        if not self.connected:
            return False
        
        try:
            self.blocked_ips.update_one(
                {'ip': ip},
                {
                    '$set': {
                        'ip': ip,
                        'blocked_at': datetime.now().isoformat(),
                        'reason': reason
                    },
                    '$inc': {'block_count': 1}
                },
                upsert=True
            )
            return True
        except Exception as e:
            logger.error(f"Block IP failed: {e}")
            return False
    
    def get_statistics(self, hours: int = 24) -> Dict:
        """Get statistics"""
        if not self.connected:
            return {}
        
        try:
            cutoff = datetime.now() - timedelta(hours=hours)
            total = self.threats.count_documents({
                'timestamp': {'$gte': cutoff.isoformat()}
            })
            
            return {
                'total_threats': total,
                'blocked_ips': self.blocked_ips.count_documents({})
            }
        except Exception as e:
            logger.error(f"Get statistics failed: {e}")
            return {}


if __name__ == "__main__":
    print("✓ MongoDB Storage Module (Optional)")
    print("  Install MongoDB and pymongo to use database storage")
    print("  The system works fine without it!")