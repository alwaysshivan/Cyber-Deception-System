Cyber Deception System (Academic + Research Hybrid):
Overview
The Cyber Deception System is an AI-powered adaptive security platform designed to detect suspicious login behavior and safely trap attackers inside a realistic fake environment (honeypot).
Instead of directly blocking attackers, the system uses machine learning risk scoring and deception techniques to protect real assets while collecting attacker intelligence.

Quickstart (Windows / VS Code)
1) Create Virtual Environment
   Set up a clean Python environment:
   python -m venv venv
   .\venv\Scripts\activate

2) Install Required Packages
   Install all dependencies:
   pip install -r requirements.txt

3) Train ML Models (One-Time Setup)
   Train the insider-threat and external-risk ML models:
   python ai_models/train_models.py
   This enables AI-based attacker risk scoring.

4) Run the Server
   Start the Flask web application:
      python app.py
   Open in browser:
    http://127.0.0.1:5000

How to Trigger Deception
To test attacker redirection:
Enter wrong login credentials 3 or more times
After repeated failures, the AI risk engine increases suspicion
High-risk users are silently redirected into a fake internal workspace (honeypot)
This prevents attackers from accessing the real system.

👉Admin Dashboard
The admin dashboard provides full attacker monitoring.
Login Credentials:
   Username: admin
   Password: admin123
Open dashboard:
   http://127.0.0.1:5000/admin
Dashboard shows:
   Captured fake credentials
   IP address + approximate location
   VPN/Proxy suspected flag
   Risk scoring level
   Attacker session activity
   Browser Extension (Demo Feature)
   A lightweight extension demonstrates credential exfiltration monitoring.

Setup:
1.Open Chrome:
   chrome://extensions
2.Enable Developer Mode
3.Click Load Unpacked
4.Select folder:
   browser_extension/

The extension sends form submissions to:
👉 http://127.0.0.1:5000/extension-log
 

Key Features
✅ AI-Based Risk Analyzer (ML Models)
✅ Adaptive Login Monitoring
✅ Honeypot Redirection after suspicious attempts
✅ Fake Company Portal Trap Environment
✅ Attacker IP + GeoIP Approx Location Tracking
✅ VPN/Proxy Detection Heuristics
✅ Insider Threat Behavior Prediction
✅ Admin Dashboard Visualization
✅ Research-level Deception Technology

Advantages / Pros
   1.Prevents real damage by isolating attackers
   2.Collects valuable threat intelligence instead of only blocking
   3.AI improves detection accuracy over static rules
   4.Works as an academic + SOC-inspired research system
   5.Strong foundation for future enterprise deception defense

Conclusion:
   This project demonstrates how AI + Cyber Deception can provide proactive defense by detecting attackers early, scoring risk intelligently, and trapping threats in a controlled honeypot environment while protecting real organizational assets.c demo only).
