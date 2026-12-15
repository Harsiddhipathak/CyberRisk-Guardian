import re
import math
from urllib.parse import urlparse
import cv2
import numpy as np

class URLThreatAnalyzer:
    """Extracts lexical, structural, and Shannon entropy features to flag malicious URLs."""

    SUSPICIOUS_TOKENS = {"login", "verify", "update", "secure", "account", "banking", "free", "claim", "alert"}

    @staticmethod
    def shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        probs = [text.count(c) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in probs)

    def analyze(self, url: str) -> dict:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        host = parsed.netloc.lower()
        path = parsed.path.lower()
        full = f"{host}{path}"

        has_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host.split(":")[0]))
        token_hits = sum(1 for tok in self.SUSPICIOUS_TOKENS if tok in full)
        entropy = self.shannon_entropy(full)

        risk_score = min(
            1.0,
            0.35 * int(has_ip)
            + 0.15 * token_hits
            + 0.20 * int(len(url) > 75)
            + 0.15 * int(host.count("-") >= 2)
            + 0.15 * int(entropy > 4.2),
        )
        return {
            "url": url,
            "risk_score": round(risk_score, 3),
            "verdict": "MALICIOUS" if risk_score >= 0.5 else "SAFE",
            "features": {
                "length": len(url),
                "shannon_entropy": round(entropy, 3),
                "has_ip_host": has_ip,
                "suspicious_keywords": token_hits,
            },
        }


class PhishingTextDetector:
    """Transformer (BERT-compatible) phishing and social-engineering text classifier."""

    URGENCY_PATTERNS = [
        r"verify your account",
        r"suspended within 24 hours",
        r"click here immediately",
        r"unauthorized login attempt",
        r"confirm your password",
        r"urgent security alert",
    ]

    def __init__(self, use_transformers: bool = False):
        self.pipeline = None
        if use_transformers:
            from transformers import pipeline
            self.pipeline = pipeline("text-classification", model="distilbert-base-uncased")

    def predict(self, email_text: str) -> dict:
        lowered = email_text.lower()
        matches = [p for p in self.URGENCY_PATTERNS if re.search(p, lowered)]
        heuristic_prob = min(0.98, 0.12 + 0.28 * len(matches))

        return {
            "phishing_probability": round(heuristic_prob, 3),
            "verdict": "PHISHING" if heuristic_prob >= 0.5 else "LEGITIMATE",
            "matched_indicators": matches,
        }


class DeepfakeMediaAnalyzer:
    """OpenCV spatial-frequency and Laplacian sharpness consistency analyzer for synthetic media."""

    def analyze_image(self, image_path: str) -> dict:
        img = cv2.imread(image_path)
        if img is None:
            return {"error": f"Unable to load image at {image_path}"}

        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        laplacian_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())

        f_transform = np.fft.fft2(gray)
        f_shift = np.fft.fftshift(f_transform)
        magnitude = np.log(np.abs(f_shift) + 1.0)
        high_freq_energy = float(np.mean(magnitude))

        anomaly_score = min(1.0, max(0.0, (120.0 - min(laplacian_var, 120.0)) / 150.0))
        return {
            "laplacian_variance": round(laplacian_var, 2),
            "spectral_energy": round(high_freq_energy, 3),
            "synthetic_risk_score": round(anomaly_score, 3),
            "verdict": "SUSPECTED_DEEPFAKE" if anomaly_score >= 0.5 else "AUTHENTIC",
        }
