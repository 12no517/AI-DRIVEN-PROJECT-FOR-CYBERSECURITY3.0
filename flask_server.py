"""
Enterprise Threat Intelligence Platform (National Level Demo)
Team: The Cyber Squad
File: flask_server.py - Dashboard with Split Lists
"""

from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import asyncio
from functools import wraps
import json

app = Flask(__name__)
CORS(app)
platform = None

# --- FAKE GEO-IP DATA FOR DEMO ---
DEMO_GEO_MAP = {
    "127.0.0.1": "Localhost",
    "192.168.1.66": "Russia",
    "10.0.0.55": "USA",
    "172.16.0.1": "China"
}

def init_platform():
    """Initialize connection to the Threat Platform"""
    global platform
    from threat_platform import ThreatIntelligencePlatform
    platform = ThreatIntelligencePlatform()

def threat_detection_middleware(f):
    """Middleware to intercept and analyze requests"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Allow IP spoofing for Demo visualization
        fake_ip = request.headers.get('X-Test-IP')
        real_ip = fake_ip if fake_ip else request.remote_addr
        
        request_data = {
            'source_ip': real_ip,
            'path': request.path,
            'method': request.method,
            'payload': '',
            'headers': dict(request.headers)
        }
        
        # Capture payload
        if request.method in ['POST', 'PUT']:
             request_data['payload'] = json.dumps(request.get_json()) if request.is_json else request.get_data(as_text=True)
        else:
             request_data['payload'] = request.query_string.decode('utf-8')
        
        # Async analysis
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(platform.process_request(request_data))
        loop.close()
        
        # Block if threat detected
        if not result['request_allowed']:
            return jsonify({
                'error': 'Blocked', 
                'reason': result['threat']['threat_type'],
                'remediation': 'See dashboard for fix'
            }), 403
        
        return f(*args, **kwargs)
    return decorated_function

# --- DASHBOARD HTML ---
DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>🛡️ Cyber Squad AI Sentinel</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root { --bg: #0f172a; --card: #1e293b; --text: #f8fafc; --accent: #3b82f6; --danger: #ef4444; --success: #22c55e; }
        body { background-color: var(--bg); color: var(--text); font-family: 'Segoe UI', sans-serif; margin: 0; padding: 20px; }
        
        .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 20px; }
        .card { background: var(--card); padding: 20px; border-radius: 12px; border: 1px solid #334155; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }
        .big-num { font-size: 2.5em; font-weight: bold; margin: 10px 0; }
        .danger { color: var(--danger); } .success { color: var(--success); }
        
        .chart-row { display: grid; grid-template-columns: 2fr 1fr; gap: 20px; margin-bottom: 20px; }
        .chart-container { position: relative; height: 300px; width: 100%; }
        
        /* AI TERMINAL */
        .ai-log { font-family: 'Courier New', monospace; font-size: 0.9em; height: 350px; overflow-y: auto; background: #000; color: #0f0; padding: 15px; border-radius: 8px; border: 1px solid #333; }
        .log-entry { margin-bottom: 20px; border-bottom: 1px solid #222; padding-bottom: 15px; }
        
        .code-block {
            background: #1e1e1e;
            color: #d4d4d4;
            padding: 15px;
            border-radius: 6px;
            font-family: 'Consolas', monospace;
            border-left: 4px solid var(--accent);
            margin-top: 10px;
            white-space: pre-wrap;
        }
        .code-label { color: var(--accent); font-size: 0.75em; font-weight: bold; text-transform: uppercase; margin-bottom: 5px; display: block; }
        
        h2 { margin-top: 0; font-size: 1.2em; opacity: 0.8; border-bottom: 1px solid #334155; padding-bottom: 10px; }
    </style>
</head>
<body>
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:30px;">
        <h1>🛡️ Cyber Squad <span style="color:var(--accent)">AI Sentinel</span></h1>
        <div style="text-align:right">
            <span style="background:var(--success); padding:4px 8px; border-radius:4px; font-size:0.8em;">● System Online</span>
            <span style="background:var(--accent); padding:4px 8px; border-radius:4px; font-size:0.8em;">● AI Auto-Fix: Enabled</span>
        </div>
    </div>

    <div class="grid">
        <div class="card"><h2>Total Traffic</h2><div class="big-num">{{ stats.total_requests }}</div></div>
        <div class="card"><h2>Threats Blocked</h2><div class="big-num danger">{{ stats.threats_blocked }}</div></div>
        <div class="card"><h2>Active Bans</h2><div class="big-num">{{ blocked_ips|length }}</div></div>
        <div class="card"><h2>Detection Rate</h2><div class="big-num success">{{ detection_rate }}%</div></div>
    </div>

    <div class="chart-row">
        <div class="card">
            <h2>📈 Live Traffic Analysis</h2>
            <div class="chart-container"><canvas id="trafficChart"></canvas></div>
        </div>
        <div class="card">
            <h2>🚨 Threat Distribution</h2>
            <div class="chart-container"><canvas id="threatTypeChart"></canvas></div>
        </div>
    </div>

    <div class="chart-row">
        
        <div class="card">
            <h2>🤖 Gemini AI Auto-Remediation (Priority View)</h2>
            <div class="ai-log">
                {% for alert in critical_alerts[::-1] %}
                <div class="log-entry">
                    <span style="color:#666">[{{ alert.timestamp.split('T')[1][:8] }}]</span>
                    <span style="color:#fff; font-weight:bold"> THREAT DETECTED: {{ alert.threat_type }}</span><br>
                    
                    <span style="color: var(--accent)">> 💡 ANALYSIS:</span>
                    <span style="color: #ccc;">{{ alert.details.ai_explanation }}</span><br>

                    <div style="margin-top:12px;">
                        <span class="code-label">🛠️ GENERATED SECURITY PATCH:</span>
                        <div class="code-block">{{ alert.details.suggested_code }}</div>
                    </div>
                </div>
                {% else %}
                <div class="log-entry" style="color: #666; text-align:center; padding-top:20px;">
                    > System Armed.<br>
                    > Waiting for SQL Injection or XSS attacks...
                </div>
                {% endfor %}
            </div>
        </div>
        
        <div class="card">
            <h2>🚫 Live Block Feed</h2>
            {% for alert in all_alerts[::-1] %}
            <div style="margin-bottom:10px; padding:10px; background:rgba(239,68,68,0.1); border-left:3px solid var(--danger);">
                <div style="font-weight:bold; color:var(--danger)">{{ alert.threat_type }}</div>
                <div style="font-size:0.9em;">
                    Source: {{ alert.source_ip }} 
                    <span style="opacity:0.6">({{ geo_map.get(alert.source_ip, 'Unknown') }})</span>
                </div>
            </div>
            {% endfor %}
        </div>
    </div>

    <script>
        // Chart Config
        Chart.defaults.color='#94a3b8'; Chart.defaults.borderColor='#334155';
        
        // Traffic Chart
        const ctxT = document.getElementById('trafficChart').getContext('2d');
        new Chart(ctxT, {
            type:'line', 
            data:{
                labels:['60s','50s','40s','30s','20s','10s','Now'],
                datasets:[
                    {label:'Traffic',data:[12,19,15,25,22,30,{{ stats.total_requests }}],borderColor:'#22c55e',fill:true,backgroundColor:'rgba(34,197,94,0.1)',tension:0.4, borderWidth:3},
                    {label:'Blocked',data:[2,1,3,0,5,2,{{ stats.threats_blocked }}],borderColor:'#ef4444',fill:true,backgroundColor:'rgba(239,68,68,0.1)',tension:0.4, borderWidth:3}
                ]
            },
            options:{responsive:true,maintainAspectRatio:false}
        });

        // Donut Chart
        const ctxD = document.getElementById('threatTypeChart').getContext('2d');
        new Chart(ctxD, {
            type:'doughnut', 
            data:{
                labels:['SQLi','XSS','Traversal','DDoS'],
                datasets:[{
                    data:[{{ stats.threats_blocked }}*0.4,{{ stats.threats_blocked }}*0.3,{{ stats.threats_blocked }}*0.2,{{ stats.threats_blocked }}*0.1],
                    backgroundColor:['#ef4444','#f59e0b','#3b82f6','#8b5cf6'],
                    borderWidth:0
                }]
            },
            options:{responsive:true,maintainAspectRatio:false,cutout:'70%'}
        });

        setTimeout(()=>location.reload(), 5000);
    </script>
</body>
</html>
"""

@app.route('/')
def dashboard():
    if platform is None: init_platform()
    stats_data = platform.get_dashboard_stats()
    
    rate = 0
    if stats_data['stats']['total_requests'] > 0:
        rate = round((stats_data['stats']['threats_detected'] / stats_data['stats']['total_requests']) * 100, 1)

    return render_template_string(
        DASHBOARD_HTML,
        stats=stats_data['stats'],
        blocked_ips=stats_data['blocked_ips'],
        # IMPORTANT: Pass BOTH lists
        all_alerts=stats_data['all_alerts'],
        critical_alerts=stats_data['critical_alerts'],
        detection_rate=rate,
        geo_map=DEMO_GEO_MAP
    )

# --- API ENDPOINTS ---
@app.route('/api/login', methods=['POST'])
@threat_detection_middleware
def login(): return jsonify({'status':'success'})

@app.route('/api/users')
@threat_detection_middleware
def get_users(): return jsonify({'status':'success', 'users': [{'id':1, 'name':'Alice'}]})

@app.route('/api/search')
@threat_detection_middleware
def search(): return jsonify({'status':'success'})

@app.route('/api/files')
@threat_detection_middleware
def get_files(): return jsonify({'status':'success'})

@app.route('/health')
def health(): return jsonify({'status':'healthy'})

@app.route('/api/reset', methods=['POST'])
def reset_stats():
    if platform:
        platform.stats={'total_requests':0,'threats_detected':0,'threats_blocked':0}
        platform.detector.blocked_ips.clear()
        platform.alerting_system.all_alerts.clear()
        platform.alerting_system.critical_alerts.clear()
        return jsonify({'status':'reset_complete'})
    return jsonify({'error':'err'}),500

if __name__ == '__main__':
    print("="*50)
    print("✓ CYBER SQUAD DASHBOARD v4.0 (Split Lists)")
    print("="*50)
    init_platform()
    app.run(debug=True, host='0.0.0.0', port=5001)