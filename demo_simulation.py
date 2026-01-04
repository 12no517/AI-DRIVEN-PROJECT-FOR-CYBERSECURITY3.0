import requests
import time

BASE_URL = "http://localhost:5001"

def send_request(name, ip, uri, is_attack=False):
    print(f"\n👤 Actor: {name}")
    print(f"   IP: {ip}")
    print(f"   Request: {uri}")
    
    headers = {'X-Test-IP': ip}
    
    try:
        response = requests.get(f"{BASE_URL}{uri}", headers=headers, timeout=2)
        
        if response.status_code == 403:
            print("   ⛔ STATUS: BLOCKED (Correct)")
        elif response.status_code == 200:
            print("   ✅ STATUS: ALLOWED (Correct)")
        else:
            print(f"   ⚠️ STATUS: {response.status_code}")
            
    except Exception as e:
        print(f"   ❌ Error: {e}")

if __name__ == "__main__":
    print("="*50)
    print("🚦 TRAFFIC SIMULATION STARTING")
    print("="*50)

    # 1. THE HACKER (Attempts SQL Injection)
    # This IP should get BLOCKED
    send_request(
        name="Bad Hacker", 
        ip="192.168.1.66", 
        uri="/api/users?id=1' UNION SELECT password--",
        is_attack=True
    )
    
    time.sleep(1)

    # 2. THE HACKER (Tries a normal request afterwards)
    # This should ALSO be blocked because the IP is now banned
    send_request(
        name="Bad Hacker (Trying again)", 
        ip="192.168.1.66", 
        uri="/api/users?id=123", # Normal request
        is_attack=False
    )

    time.sleep(1)

    # 3. THE GOOD USER (Normal Employee)
    # This comes from a DIFFERENT IP, so it should be ALLOWED
    send_request(
        name="Good Employee", 
        ip="10.0.0.55",   # <--- THIS IS THE NON-MALICIOUS IP
        uri="/api/users?id=123",
        is_attack=False
    )
    
    print("\n" + "="*50)
    print("Check your dashboard!")