"""
AI-Powered Threat Intelligence Platform (Final Fixed)
Team: The Cyber Squad
File 1: threat_platform.py - Core detection + AI Integration + Persistence + Split Alerts
"""

import asyncio
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
import re
from collections import defaultdict, deque
import hashlib
import urllib.parse
import os

# --- IMPORT AI MODULE ---
# Ensure gemini_threat_analyzer.py is in the same folder
from gemini_threat_analyzer import GeminiThreatAnalyzer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class ThreatEvent:
    """Represents a detected threat event"""
    timestamp: str
    threat_type: str
    severity: str
    source_ip: str
    target_endpoint: str
    payload: str
    confidence_score: float
    is_blocked: bool
    details: Dict


class AnomalyDetector:
    """ML-based anomaly detection for zero-day threats"""
    
    def __init__(self):
        self.request_patterns = defaultdict(lambda: deque(maxlen=100))
        
    def analyze_traffic_pattern(self, ip: str, request_data: Dict) -> Dict:
        """Analyze traffic patterns for anomalies"""
        self.request_patterns[ip].append({
            'timestamp': datetime.now().timestamp(),
            'path': request_data.get('path', ''),
            'size': len(str(request_data.get('payload', '')))
        })
        
        patterns = list(self.request_patterns[ip])
        anomaly_score = 0.0
        anomalies = []
        
        # Check frequency
        if len(patterns) > 10:
            time_diffs = [patterns[i]['timestamp'] - patterns[i-1]['timestamp'] for i in range(1, len(patterns))]
            avg_interval = sum(time_diffs) / len(time_diffs) if time_diffs else 0
            if avg_interval < 0.1:
                anomaly_score += 0.3
                anomalies.append("High request frequency")
        
        return {
            'anomaly_score': min(anomaly_score, 1.0),
            'anomalies': anomalies,
            'is_anomalous': anomaly_score > 0.5
        }


class ThreatDetector:
    """Core threat detection module using pattern matching and ML"""
    
    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        # LOAD PERSISTENT BLOCKLIST
        self.blocked_ips = self._load_blocked_ips()
        
        # --- REGEX PATTERNS ---
        self.sql_injection_patterns = [
            r"UNION\s+(ALL\s+)?SELECT",
            r"OR\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",
            r"AND\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",
            r"';--", r"--\s*$", r"#\s*$",
            r"DROP\s+TABLE", r"INSERT\s+INTO", r"xp_cmdshell"
        ]
        
        self.xss_patterns = [
            r"<script[^>]*>", r"javascript:", r"vbscript:",
            r"onload\s*=", r"onerror\s*=", r"onclick\s*=",
            r"alert\s*\(", r"<iframe", r"<img[^>]+src"
        ]
        
        self.path_traversal_patterns = [
            r"\.\./", r"\.\.\\", r"%2e%2e/", r"/etc/passwd", r"c:\\windows"
        ]

    def _load_blocked_ips(self) -> set:
        """Load blocked IPs from file so we don't forget them on restart"""
        try:
            if os.path.exists('blocked_ips.json'):
                with open('blocked_ips.json', 'r') as f:
                    data = json.load(f)
                    logger.info(f"✓ Loaded {len(data)} blocked IPs from storage")
                    return set(data)
        except Exception as e:
            logger.error(f"Failed to load blocklist: {e}")
        return set()

    def _save_blocked_ips(self):
        """Save blocked IPs to file"""
        try:
            with open('blocked_ips.json', 'w') as f:
                json.dump(list(self.blocked_ips), f)
        except Exception as e:
            logger.error(f"Failed to save blocklist: {e}")

    def detect_sql_injection(self, payload: str) -> Dict:
        try:
            decoded = urllib.parse.unquote(payload).lower()
        except:
            decoded = payload.lower()
            
        matches = [p for p in self.sql_injection_patterns if re.search(p, decoded, re.IGNORECASE)]
        
        if matches:
            return {'detected': True, 'confidence': 0.95, 'patterns_matched': matches, 'severity': 'CRITICAL'}
        return {'detected': False}
    
    def detect_xss(self, payload: str) -> Dict:
        try:
            decoded = urllib.parse.unquote(payload).lower()
        except:
            decoded = payload.lower()
            
        matches = [p for p in self.xss_patterns if re.search(p, decoded, re.IGNORECASE)]
        
        if matches:
            return {'detected': True, 'confidence': 0.90, 'patterns_matched': matches, 'severity': 'HIGH'}
        return {'detected': False}
    
    def detect_path_traversal(self, payload: str) -> Dict:
        try:
            decoded = urllib.parse.unquote(payload).lower()
        except:
            decoded = payload.lower()
            
        matches = [p for p in self.path_traversal_patterns if re.search(p, decoded, re.IGNORECASE)]
        
        if matches:
            return {'detected': True, 'confidence': 0.90, 'patterns_matched': matches, 'severity': 'HIGH'}
        return {'detected': False}
    
    async def analyze_request(self, request_data: Dict) -> Optional[ThreatEvent]:
        ip = request_data.get('source_ip', 'unknown')
        path = request_data.get('path', '')
        payload = request_data.get('payload', '')
        
        # 1. CHECK BLOCKLIST FIRST
        if ip in self.blocked_ips:
            return ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='BLOCKED_IP',
                severity='CRITICAL',
                source_ip=ip, target_endpoint=path, payload='[BLOCKED]',
                confidence_score=1.0, is_blocked=True,
                details={'reason': 'IP in blocklist'}
            )
        
        analysis_string = f"{path}?{payload}"
        
        sql = self.detect_sql_injection(analysis_string)
        xss = self.detect_xss(analysis_string)
        trav = self.detect_path_traversal(analysis_string)
        anom = self.anomaly_detector.analyze_traffic_pattern(ip, request_data)
        
        threat = None
        
        if sql['detected']:
            threat = ThreatEvent(datetime.now().isoformat(), 'SQL_INJECTION', sql['severity'], ip, path, payload, sql['confidence'], True, sql)
        elif xss['detected']:
            threat = ThreatEvent(datetime.now().isoformat(), 'XSS', xss['severity'], ip, path, payload, xss['confidence'], True, xss)
        elif trav['detected']:
            threat = ThreatEvent(datetime.now().isoformat(), 'PATH_TRAVERSAL', trav['severity'], ip, path, payload, trav['confidence'], True, trav)
        elif anom['is_anomalous']:
            threat = ThreatEvent(datetime.now().isoformat(), 'ANOMALOUS_BEHAVIOR', 'MEDIUM', ip, path, payload, anom['anomaly_score'], True, anom)
            
        if threat and threat.is_blocked:
            self.blocked_ips.add(ip)
            self._save_blocked_ips() # PERSISTENCE SAVE
            logger.warning(f"Blocking IP {ip} for {threat.threat_type}")
            
        return threat


class AutomatedResponseEngine:
    def __init__(self):
        self.response_log = []
    
    async def execute_response(self, threat: ThreatEvent) -> Dict:
        actions = [f"BLOCKED IP: {threat.source_ip}"] if threat.is_blocked else ["MONITORING"]
        response = {
            'threat_id': hashlib.md5(f"{threat.timestamp}{threat.source_ip}".encode()).hexdigest()[:8],
            'actions_taken': actions,
            'timestamp': datetime.now().isoformat()
        }
        self.response_log.append(response)
        return response


class AlertingSystem:
    def __init__(self):
        self.all_alerts = []      # Stores everything (Thousands of logs)
        self.critical_alerts = [] # Stores ONLY the AI Analyzed attacks
    
    async def send_alert(self, threat: ThreatEvent, response: Dict):
        alert = {
            'alert_id': response['threat_id'],
            'timestamp': threat.timestamp,
            'severity': threat.severity,
            'threat_type': threat.threat_type,
            'source_ip': threat.source_ip,
            'details': threat.details
        }
        
        self.all_alerts.append(alert)
        
        # Separate list for AI Dashboard (Don't let blocked IPs spam this list)
        if threat.threat_type != 'BLOCKED_IP':
            self.critical_alerts.append(alert)
            
        return alert


class ThreatIntelligencePlatform:
    """Main Orchestrator"""
    
    def __init__(self):
        self.detector = ThreatDetector()
        self.response_engine = AutomatedResponseEngine()
        self.alerting_system = AlertingSystem()
        
        # INITIALIZE AI ANALYZER
        self.ai_analyzer = GeminiThreatAnalyzer()
        
        self.stats = {'total_requests': 0, 'threats_detected': 0, 'threats_blocked': 0}
    
    async def process_request(self, request_data: Dict) -> Dict:
        path = request_data.get('path', '')
        if path in ['/', '/api/stats', '/health', '/favicon.ico']:
            return {'request_allowed': True, 'threat_detected': False}
        
        self.stats['total_requests'] += 1
        threat = await self.detector.analyze_request(request_data)
        
        if threat:
            self.stats['threats_detected'] += 1
            if threat.is_blocked: self.stats['threats_blocked'] += 1
            
            # --- CRITICAL: AI AUTO-REMEDIATION STEP ---
            # If it's a real attack (not just a blocklist check), ask AI for a fix
            if threat.threat_type != "BLOCKED_IP":
                logger.info(f"🤖 AI Analyzing: {threat.threat_type}")
                try:
                    # Call Gemini (or Simulation)
                    ai_result = await self.ai_analyzer.analyze_threat(request_data, threat.details)
                    
                    # ATTACH FIX TO THREAT OBJECT
                    threat.details['ai_explanation'] = ai_result.explanation
                    threat.details['suggested_code'] = ai_result.fixed_code_snippet
                except Exception as e:
                    logger.error(f"AI Analysis Failed: {e}")
                    threat.details['ai_explanation'] = "AI Analysis unavailable"
                    threat.details['suggested_code'] = "# No fix available"

            response = await self.response_engine.execute_response(threat)
            alert = await self.alerting_system.send_alert(threat, response)
            
            return {
                'request_allowed': False,
                'threat': asdict(threat),
                'response': response
            }
        
        return {'request_allowed': True}

    def get_dashboard_stats(self) -> Dict:
        return {
            'stats': self.stats,
            'blocked_ips': list(self.detector.blocked_ips),
            # RETURN TWO SEPARATE LISTS
            'all_alerts': self.alerting_system.all_alerts[-20:], 
            'critical_alerts': self.alerting_system.critical_alerts[-10:] 
        }