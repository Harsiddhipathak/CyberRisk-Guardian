# CyberRisk Guardian — AI-Powered Multi-Modal Threat Detection Platform

Unified cybersecurity threat-detection backend integrating **BERT-based phishing classification**, **lexical/entropy malicious URL analysis**, and **OpenCV spectral deepfake detection** exposed through asynchronous **FastAPI** REST endpoints.

## Architecture & Modules
- **Malicious URL Scanner (`/api/scan/url`):** Evaluates Shannon entropy, IP-based hosts, length anomalies, and social-engineering tokens.
- **Phishing Text Classifier (`/api/scan/email`):** Transformer-ready NLP pipeline detecting credential-harvesting and urgency patterns.
- **Deepfake Media Analyzer:** OpenCV Laplacian variance and 2D-FFT spectral energy detector for synthetic image artifacts.

## Quickstart
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload

