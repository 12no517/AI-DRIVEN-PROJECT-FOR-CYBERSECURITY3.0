"""
Reset Demo Statistics
Team: The Cyber Squad
Run this to reset all stats for a fresh demo
"""

import requests

BASE_URL = "http://localhost:5001"

def reset_stats():
    """Reset all statistics"""
    print("=" * 60)
    print("🔄 RESETTING STATISTICS")
    print("=" * 60)
    
    try:
        # Check if server is running
        requests.get(f"{BASE_URL}/health", timeout=2)
        print("\n✓ Server is running")
        
        # Reset stats
        response = requests.post(f"{BASE_URL}/api/reset", timeout=2)
        
        if response.status_code == 200:
            print("✓ Statistics reset successfully!")
            print("\n📊 Dashboard ready for fresh demo:")
            print(f"   {BASE_URL}")
            print("\n🎯 Now run: python test_attacks.py")
            print("=" * 60)
        else:
            print(f"❌ Reset failed: {response.status_code}")
            
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Server not running!")
        print("   Start it with: python flask_server.py")
    except Exception as e:
        print(f"\n❌ Error: {e}")


if __name__ == "__main__":
    reset_stats()