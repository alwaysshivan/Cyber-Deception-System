# SentinelDecept (Academic + Research Hybrid)

## Quickstart (Windows / VS Code)
1) Create venv
   - `python -m venv venv`
   - `.\venv\Scripts\activate`

2) Install deps
   - `pip install -r requirements.txt`

3) Train ML models (one-time)
   - `python ai_models/train_models.py`

4) Run server
   - `python app.py`
   - Open: http://127.0.0.1:5000

## How to trigger deception
- Enter wrong credentials on the home login **3 or more times**.
- On the 3rd+ failure (and high risk), you'll be redirected to a fake internal workspace.

## Admin dashboard
- Login with:
  - username: admin
  - password: admin123
- Open dashboard: http://127.0.0.1:5000/admin

## Browser extension (demo)
- Chrome -> `chrome://extensions` -> Developer mode -> Load unpacked -> select `browser_extension/`
- The extension will send submitted form fields to `http://127.0.0.1:5000/extension-log` (academic demo only).
