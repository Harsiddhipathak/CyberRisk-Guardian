import os
import tempfile
from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.detectors import URLThreatAnalyzer, PhishingTextDetector, DeepfakeMediaAnalyzer

app = FastAPI(title="CyberRisk Guardian Platform", version="2.0.0")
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

@app.post("/api/scan/url")
def scan_url(req: URLRequest):
    return url_analyzer.analyze(req.url)

@app.post("/api/scan/email")
def scan_email(req: EmailRequest):
    return phishing_detector.predict(req.text)

@app.post("/api/scan/image")
async def scan_image(file: UploadFile = File(...)):
    suffix = os.path.splitext(file.filename or "upload.png")[1] or ".png"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    try:
        result = deepfake_analyzer.analyze_image(tmp_path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    return result
