# ScamShield AI
Run: `pip install -r requirements.txt` -> `python train_model.py` -> `python app.py` -> open http://127.0.0.1:5000
Improve accuracy: add `data/extra.csv` (columns `text,label`; 1=scam, 0=safe, e.g. the UCI SMS Spam Collection) and re-run `python train_model.py`.
