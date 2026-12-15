import os
import tempfile
from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.detectors import URLThreatAnalyzer, PhishingTextDetector, DeepfakeMediaAnalyzer
from app.database import init_db, log_scan, get_recent_scans

init_db()
app = FastAPI(title="CyberRisk Guardian SOC Platform", version="3.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

url_analyzer = URLThreatAnalyzer()
phishing_detector = PhishingTextDetector(use_transformers=False)
deepfake_analyzer = DeepfakeMediaAnalyzer()

class URLRequest(BaseModel):
    url: str

class EmailRequest(BaseModel):
    text: str

@app.get("/")
def serve_ui():
    return FileResponse("frontend/index.html")

@app.get("/api/history")
def scan_history():
    return get_recent_scans()

@app.post("/api/scan/url")
def scan_url(req: URLRequest):
    res = url_analyzer.analyze(req.url)
    log_scan("URL Scanner", req.url, res["risk_score"], res["verdict"])
    return res

@app.post("/api/scan/email")
def scan_email(req: EmailRequest):
    res = phishing_detector.predict(req.text)
    log_scan("Email NLP", req.text, res["phishing_probability"], res["verdict"])
    return res

@app.post("/api/scan/image")
async def scan_image(file: UploadFile = File(...)):
    filename = file.filename or "uploaded_media.png"
    suffix = os.path.splitext(filename)[1] or ".png"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    try:
        res = deepfake_analyzer.analyze_image(tmp_path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    if "synthetic_risk_score" in res:
        log_scan("Deepfake CV", filename, res["synthetic_risk_score"], res["verdict"])
    return res
