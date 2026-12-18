import os, re, json, sqlite3, joblib
from flask import Flask, render_template, request, jsonify
BASE = os.path.dirname(os.path.abspath(__file__))
MODEL, DB = os.path.join(BASE, "model/scam_model.pkl"), os.path.join(BASE, "scamshield.db")
if not os.path.exists(MODEL):
    import subprocess, sys; subprocess.run([sys.executable, "train_model.py"], cwd=BASE, check=True)
model = joblib.load(MODEL)
app = Flask(__name__)

# key: (regex, weight, title, advice)
SIG = {
 "otp": (r"\b(share|send|tell|give|provide|forward|enter|confirm|read out)\b[^.\n]{0,40}\b(otp|pin|cvv|password)\b|\b(otp|pin|cvv)\b[^.\n]{0,30}\b(share|send|forward)\b", 35, "OTP / PIN request", "Never share OTP, PIN or CVV - banks never ask for them."),
 "urgency": (r"\b(urgent|immediately|right now|act now|asap|hurry|last chance|final (notice|warning)|expires?|within \d+ (hours?|hrs|minutes?)|today only|tonight|will be (blocked|suspended|disconnected|deactivated|closed)|deactivated|suspended)\b", 18, "Urgency / pressure", "Scammers create panic. Pause and verify before acting."),
 "payment": (r"\b(pay|transfer|send|deposit)\b[^.\n]{0,40}(rs\.?|₹|inr|fee|\d)|\b(processing|registration|insurance|redelivery|advance) fee\b|scan[^.\n]{0,20}qr|enter[^.\n]{0,20}upi pin", 25, "Payment / money request", "Never pay 'fees' to receive prizes, loans, jobs or refunds."),
 "prize": (r"\b(you have won|you won|won rs\.?|winner|lucky draw|lottery|prize|congratulations|cashback|reward)\b", 20, "Prize / reward bait", "Genuine lotteries never ask you to pay to claim a prize."),
 "kyc": (r"\b(kyc|pan card|aadhaar|verify (your )?(account|details|card)|update (your )?(details|kyc|pan))\b", 20, "Account / KYC verification", "Do KYC only inside your bank's official app or branch."),
 "credentials": (r"\b(card number|cvv|upi pin|atm pin|net ?banking|password|login details)\b", 28, "Sensitive credential request", "Never type card or banking details from a message link."),
 "threat": (r"\b(arrest|police|cbi|customs|legal action|court|income tax|rbi|illegal|(do not|don't) tell anyone)\b", 18, "Authority impersonation / threat", "Government agencies do not threaten or demand money by SMS."),
 "remote": (r"\b(anydesk|teamviewer|quicksupport|screen ?share|install [^.\n]{0,20}app)\b", 30, "Remote-access tool request", "Never install screen-sharing apps at a stranger's request."),
 "job": (r"\b(work from home|part[- ]time job|earn rs\.?\s?[\d,]+ daily|data entry|you are selected)\b", 18, "Too-good-to-be-true job offer", "Real employers never charge a registration/deposit fee."),
 "invest": (r"\b(guaranteed returns?|double your money|crypto|trading tips|high returns?|invest)\b", 20, "Investment / crypto bait", "Guaranteed high returns are always a red flag."),
 "loan": (r"\b(pre-?approved loan|loan (sanctioned|approved)|no documents|instant loan)\b", 20, "Instant loan offer", "Check loan apps on RBI's list; never pay fees upfront."),
}
CATS = {"otp": "OTP Fraud", "kyc": "Phishing / Fake KYC", "credentials": "Phishing / Fake KYC", "prize": "Lottery / Prize Scam", "job": "Fake Job Offer",
        "invest": "Investment / Crypto Scam", "loan": "Loan Scam", "threat": "Impersonation / Threat Scam", "remote": "Tech Support / Remote Access Scam"}
URL = re.compile(r"(?:https?://|www\.)[^\s]+|\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|t\.co)/\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:xyz|top|click|tk|ml|gq|link|site|online|buzz)\b\S*", re.I)
TRUST = ("amazon.in", "amazon.com", "flipkart.com", "google.com", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com", "gov.in", "irctc.co.in", "swiggy.com", "zomato.com")

def link_risk(u):
    s, why, l = 0, [], u.lower()
    host = re.sub(r"^https?://|^www\.", "", l).split("/")[0]
    if host.endswith(TRUST) and l.startswith("https"): return 0, []
    if re.search(r"bit\.ly|tinyurl|cutt\.ly|rb\.gy|t\.co/", l): s += 30; why.append("URL shortener hides real site")
    if re.match(r"(https?://)?\d{1,3}(\.\d{1,3}){3}", l): s += 35; why.append("raw IP address")
    if re.search(r"\.(xyz|top|click|tk|ml|gq|link|site|online|buzz)\b", host): s += 30; why.append("suspicious domain ending")
    if l.startswith("http://"): s += 12; why.append("not HTTPS")
    if re.search(r"kyc|verify|secure|login|update|claim|refund|bank|reward", host): s += 20; why.append("phishing keyword in domain")
    return min(s, 45), why or ["unverified link"]

def analyze(text):
    ml = float(model.predict_proba([text])[0][1]) * 100
    clean = re.sub(r"(do not|don't|dont|never|not to)\s+(share|disclose|give|tell)\b[^.\n]*", " ", text, flags=re.I)
    warns, hl, flags, rule = [], [], set(), 0
    for k, (rx, w, title, adv) in SIG.items():
        ms = [m.group(0) for m in re.finditer(rx, clean, re.I)]
        if ms:
            flags.add(k); rule += w; hl += [{"text": m, "type": k} for m in ms]
            warns.append({"type": k, "title": title, "evidence": ms[0][:60], "advice": adv})
    links = []
    for m in URL.finditer(text):
        u = m.group(0).rstrip(".,;)!"); sc, why = link_risk(u)
        links.append({"url": u, "risk": sc, "why": why})
        if sc: rule += sc; hl.append({"text": u, "type": "link"}); flags.add("link")
    if links and any(x["risk"] for x in links):
        warns.insert(0, {"type": "link", "title": "Suspicious link", "evidence": links[0]["url"][:60], "advice": "Do not tap it. " + "; ".join(links[0]["why"]).capitalize() + "."})
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > .5: rule += 5
    if text.count("!") >= 3: rule += 5
    score = round(min(100, .5 * ml + .5 * min(100, rule * 1.35)))
    if not flags: score = min(score, 25)
    if score >= 60 and not flags: score = 45
    verdict = "SCAM" if score >= 60 else "SUSPICIOUS" if score >= 30 else "SAFE"
    cats = []
    if verdict != "SAFE":
        cats = list(dict.fromkeys(CATS[k] for k in SIG if k in flags and k in CATS))
        if re.search(r"parcel|courier|customs|delivery", text, re.I) and ("link" in flags or "payment" in flags): cats.append("Delivery / Courier Scam")
        if re.search(r"electricity|power|bill", text, re.I) and ("urgency" in flags or "payment" in flags): cats.append("Utility Bill Scam")
        cats = cats or ["Generic Suspicious Message"]
    recs = list(dict.fromkeys(w["advice"] for w in warns))
    recs += ["Do not reply, click or call back. Block the sender.", "Report it at cybercrime.gov.in or call 1930 (India)."] if verdict != "SAFE" else ["No major scam signals found. Still avoid sharing OTP/PIN with anyone."]
    return dict(score=score, verdict=verdict, ml=round(ml, 1), categories=cats[:3], warnings=warns, highlights=hl, links=links, recommendations=recs[:6],
                checks=dict(link="link" in flags, otp="otp" in flags or "credentials" in flags, payment="payment" in flags or "prize" in flags, urgency="urgency" in flags))

def db(q, a=(), one=False):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, message TEXT, score INT, verdict TEXT, category TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)")
    r = c.execute(q, a).fetchall(); c.commit(); c.close(); return r

@app.route("/")
def index(): return render_template("index.html")
@app.post("/api/analyze")
def api_analyze():
    text = (request.get_json(silent=True) or {}).get("message", "").strip()
    if len(text) < 5: return jsonify(error="Please paste a message (at least 5 characters)."), 400
    r = analyze(text[:3000])
    db("INSERT INTO scans(message,score,verdict,category) VALUES(?,?,?,?)", (text[:200], r["score"], r["verdict"], ", ".join(r["categories"]) or "-"))
    return jsonify(r)
@app.get("/api/history")
def history():
    rows = db("SELECT * FROM scans ORDER BY id DESC LIMIT 8")
    st = db("SELECT COUNT(*) t, SUM(verdict='SCAM') s, SUM(verdict='SAFE') f FROM scans")[0]
    return jsonify(history=[dict(r) for r in rows], stats=dict(total=st["t"], scam=st["s"] or 0, safe=st["f"] or 0))
@app.delete("/api/history")
def clear(): db("DELETE FROM scans"); return jsonify(ok=True)
@app.get("/api/model")
def info(): return jsonify(json.load(open(os.path.join(BASE, "model/metrics.json"))))
if __name__ == "__main__": app.run(debug=True)
