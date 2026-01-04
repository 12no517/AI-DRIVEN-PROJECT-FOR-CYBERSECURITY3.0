# 🛡️ AI-Powered Threat Intelligence Platform
**Team:** The Cyber Squad  
**Event:** Next Wave OpenAI Buildathon  
**Version:** 3.0 (Enterprise Edition)

---

## 🚀 Project Overview
This is a Next-Gen Web Application Firewall (WAF) that goes beyond simple blocking. It uses a **Hybrid AI Engine** to detect Zero-Day attacks and **automatically generates code patches** to fix the underlying vulnerabilities.

### 🌟 Key Features (National Level)
1.  **Real-Time Threat Detection:** Instantly blocks SQL Injection, XSS, Path Traversal, and DDoS.
2.  **Gemini AI Auto-Remediation:** Generates actual Python/SQL code fixes for developers.
3.  **Live Enterprise Dashboard:** Dark-mode UI with real-time animated traffic graphs.
4.  **Smart Persistence:** Remembers blocked hackers even after a server restart.
5.  **Simulation Mode:** Works offline (without API keys) for reliable demos.

---

## 🛠️ Prerequisites
* **Python 3.8+** installed on your machine.
* **Google Gemini API Key** (Optional - System runs in "Simulation Mode" if missing).

---

## ⚡ Setup Instructions

### 1. Install Dependencies
Open your terminal in the project folder and run:
```bash
pip install flask flask-cors google-generativeai asyncio