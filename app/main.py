from fastapi import FastAPI
from pydantic import BaseModel
from app.detectors import URLThreatAnalyzer, PhishingTextDetector, DeepfakeMediaAnalyzer

app = FastAPI(title="CyberRisk Guardian API", version="1.0.0")

url_analyzer = URLThreatAnalyzer()
phishing_detector = PhishingTextDetector(use_transformers=False)
deepfake_analyzer = DeepfakeMediaAnalyzer()

class URLRequest(BaseModel):
    url: str

class EmailRequest(BaseModel):
    text: str

@app.get("/")
def health():
    return {"status": "online", "service": "CyberRisk Guardian Multi-Modal Threat Detection"}

@app.post("/api/scan/url")
def scan_url(req: URLRequest):
    return url_analyzer.analyze(req.url)

@app.post("/api/scan/email")
def scan_email(req: EmailRequest):
    return phishing_detector.predict(req.text)
