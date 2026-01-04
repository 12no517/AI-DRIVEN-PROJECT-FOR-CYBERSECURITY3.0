"""
Attack Simulator for Testing
Team: The Cyber Squad
Run this WHILE flask_server.py is running to generate test attacks
"""

import requests
import time

BASE_URL = "http://localhost:5001"

def test_attack(name, url, expected_block=True):
    """Test a single attack"""
    print(f"\n{'='*60}")
    print(f"🎯 Testing: {name}")
    print(f"   URL: {url}")
    
    try:
        response = requests.get(url, timeout=5)
        
        if response.status_code == 403:
            print(f"   ❌ BLOCKED (as expected)")
            print(f"   Response: {response.json()}")
            return True
        else:
            print(f"   ✅ ALLOWED")
            print(f"   Status: {response.status_code}")
            return False
            
    except requests.exceptions.RequestException as e:
        print(f"   ⚠️  Error: {e}")
        return False


def run_all_tests():
    """Run all attack tests"""
    
    print("="*60)
    print("🛡️  THREAT INTELLIGENCE PLATFORM - ATTACK SIMULATOR")
    print("="*60)
    print("\n⚠️  Make sure flask_server.py is running!")
    print("   Start it with: python flask_server.py")
    print("\n   Dashboard: http://localhost:5000")
    print("="*60)
    
    time.sleep(2)
    
    # Check if server is running
    try:
        response = requests.get(f"{BASE_URL}/health", timeout=2)
        print(f"\n✓ Server is running")
    except:
        print(f"\n❌ ERROR: Server not running!")
        print(f"   Please start it first: python flask_server.py")
        return
    
    # Test attacks
    attacks = [
        {
            'name': 'SQL Injection - UNION SELECT',
            'url': f"{BASE_URL}/api/users?id=1' UNION SELECT password FROM users--",
            'should_block': True
        },
        {
            'name': 'SQL Injection - OR statement',
            'url': f"{BASE_URL}/api/users?id=1' OR '1'='1",
            'should_block': True
        },
        {
            'name': 'XSS - Script tag',
            'url': f"{BASE_URL}/api/search?q=<script>alert('XSS')</script>",
            'should_block': True
        },
        {
            'name': 'XSS - JavaScript protocol',
            'url': f"{BASE_URL}/api/search?q=javascript:alert(document.cookie)",
            'should_block': True
        },
        {
            'name': 'Path Traversal - Unix',
            'url': f"{BASE_URL}/api/files?path=../../etc/passwd",
            'should_block': True
        },
        {
            'name': 'Path Traversal - Windows',
            'url': f"{BASE_URL}/api/files?path=..\\..\\Windows\\System32",
            'should_block': True
        },
        {
            'name': 'Normal Request 1',
            'url': f"{BASE_URL}/api/users?id=123",
            'should_block': False
        },
        {
            'name': 'Normal Request 2',
            'url': f"{BASE_URL}/api/search?q=hello world",
            'should_block': False
        },
    ]
    
    blocked_count = 0
    allowed_count = 0
    
    for attack in attacks:
        was_blocked = test_attack(attack['name'], attack['url'], attack['should_block'])
        
        if was_blocked:
            blocked_count += 1
        else:
            allowed_count += 1
        
        time.sleep(0.5)  # Small delay between requests
    
    # Summary
    print("\n" + "="*60)
    print("📊 TEST SUMMARY")
    print("="*60)
    print(f"   Total Tests: {len(attacks)}")
    print(f"   Blocked: {blocked_count}")
    print(f"   Allowed: {allowed_count}")
    print(f"\n   🌐 View Dashboard: {BASE_URL}")
    print("="*60)


def simulate_ddos():
    """Simulate DDoS attack (many rapid requests)"""
    print("\n" + "="*60)
    print("🚨 SIMULATING DDoS ATTACK")
    print("="*60)
    print("   Sending 50 rapid requests...")
    
    for i in range(50):
        try:
            requests.get(f"{BASE_URL}/api/users?id={i}", timeout=1)
            print(f"   Request {i+1}/50", end='\r')
        except:
            pass
        time.sleep(0.05)
    
    print("\n   ✓ DDoS simulation complete")
    print("   Check dashboard for DDoS detection!")


if __name__ == "__main__":
    import sys
    
    print("\n")
    print("Choose an option:")
    print("1. Run all attack tests")
    print("2. Simulate DDoS attack")
    print("3. Both (recommended for demo)")
    print()
    
    choice = input("Enter choice (1/2/3): ").strip()
    
    if choice == "1":
        run_all_tests()
    elif choice == "2":
        simulate_ddos()
    elif choice == "3":
        run_all_tests()
        time.sleep(2)
        simulate_ddos()
    else:
        print("Invalid choice!")
    
    print("\n✅ Done! Check your dashboard at http://localhost:5000")
    print("   Press Ctrl+C to exit")