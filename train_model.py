"""Builds the dataset, trains TF-IDF + Logistic Regression, saves model + metrics.
Optional: put a real dataset at data/extra.csv with columns text,label (1=scam, 0=safe) to improve it."""
import os, json, random, joblib, pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
random.seed(7)
F = dict(bank=["SBI","HDFC","ICICI","Axis Bank","PNB","Kotak"], amt=["1,500","5,000","49,999","2,50,000","10 lakh"],
 link=["bit.ly/3xKyc9","http://sbi-kyc-update.xyz/login","tinyurl.com/claim-now","http://hdfc-secure.top/verify","http://192.168.4.7/pay"],
 otp=["482913","730156","115902","908274"], co=["Amazon","Flipkart","Swiggy","Zomato","Myntra"],
 name=["Ravi","Priya","Anil","Sneha","Kiran"], t=["10 AM","4 PM","6:30 PM","tomorrow"], ph=["9876543210","8123456789"])
SCAM = ["URGENT: Your {bank} account will be blocked today. Update KYC immediately: {link}",
"Dear customer, share the OTP {otp} sent to your mobile to avoid account suspension. Call {ph}",
"Congratulations! You have won Rs {amt} in the lucky draw. Claim your prize now by paying a small processing fee: {link}",
"Part time job! Earn Rs {amt} daily working from home. Pay registration fee and message on WhatsApp {ph}",
"Your parcel is held at customs. Pay Rs 49 redelivery fee at {link} within 24 hours or it will be returned",
"Invest Rs 10000 and get guaranteed returns of Rs {amt} in 7 days. Crypto trading tips, join now {link}",
"Pre-approved loan of Rs {amt} sanctioned. No documents needed. Pay insurance fee to release funds {link}",
"Your electricity bill is unpaid. Power will be disconnected tonight. Call {ph} immediately or pay at {link}",
"This is {bank} support. Install AnyDesk and tell us the code to reverse the wrong transaction of Rs {amt}",
"Income tax refund of Rs {amt} approved. Enter your card number, CVV and PIN to receive it: {link}",
"Police notice: your Aadhaar is linked to illegal activity. Transfer Rs {amt} to avoid arrest. Do not tell anyone",
"Dear user your {bank} debit card is deactivated. Verify card details and PIN now {link}",
"You have received cashback of Rs {amt}. Scan QR code and enter UPI PIN to accept",
"Hi, this is {name} from HR. You are selected for work from home job, send Rs {amt} deposit for laptop to confirm"]
SAFE = ["Rs {amt} debited from your {bank} account ending 4821 via UPI. If not you, call the bank helpline. Never share OTP with anyone.",
"{otp} is your OTP for {co} login. Valid for 10 minutes. Do not share it with anyone.",
"Your {co} order has been shipped and will arrive {t}. Track it in the app.",
"Hey {name}, are we meeting at {t} for the project discussion?",
"Reminder: your appointment with Dr. {name} is at {t}. Reply YES to confirm.",
"Hi {name}, please find the lab record submission schedule attached. Submit by {t}.",
"Thanks for shopping with {co}. Your invoice is available in your account. Have a great day!",
"Please buy vegetables on your way back home. Call me when you reach.",
"Your monthly {bank} credit card statement is ready. View it in the official app.",
"Class notice: tomorrow's DBMS lecture is moved to {t}. Please inform your friends.",
"Happy birthday {name}! Wishing you a wonderful year ahead. Party at my place this weekend.",
"Your recharge of Rs 299 is successful. Validity 28 days. Thank you for choosing us.",
"Hi {name}, the meeting is rescheduled to {t}. The link is on the official college portal.",
"Your {co} delivery partner {name} is arriving with your order. Have a nice day.",
"Can you send me the notes for the AI unit test? I will return them by {t}."]
def fill(t): return t.format(**{k: random.choice(v) for k, v in F.items()})
def build():
    rows = []
    for _ in range(1400):
        for tpl, y in ((random.choice(SCAM), 1), (random.choice(SAFE), 0)):
            s = fill(tpl)
            if random.random() < .3: s = s.lower()
            if random.random() < .2: s += random.choice([" Thanks", " Regards", "!!", ""])
            rows.append((s, y))
    df = pd.DataFrame(rows, columns=["text", "label"]).drop_duplicates()
    if os.path.exists("data/extra.csv"): df = pd.concat([df, pd.read_csv("data/extra.csv")[["text", "label"]]])
    return df
if __name__ == "__main__":
    df = build(); os.makedirs("model", exist_ok=True)
    Xtr, Xte, ytr, yte = train_test_split(df.text, df.label, test_size=.2, random_state=1, stratify=df.label)
    pipe = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, lowercase=True, min_df=1),
                         LogisticRegression(C=8, max_iter=1000, class_weight="balanced"))
    pipe.fit(Xtr, ytr); p = pipe.predict(Xte)
    m = dict(accuracy=accuracy_score(yte, p), precision=precision_score(yte, p), recall=recall_score(yte, p), f1=f1_score(yte, p), samples=len(df))
    pipe.fit(df.text, df.label)
    joblib.dump(pipe, "model/scam_model.pkl"); json.dump(m, open("model/metrics.json", "w"))
    print("Model trained:", {k: round(v, 4) for k, v in m.items()})
