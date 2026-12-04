"""
QR Code Safety Scanner (image upload + live camera).
Never opens the links it checks.

Install:
pip install flask opencv-python-headless numpy

Run:
python qr_scanner.py

Open:
http://127.0.0.1:5000

The camera works only on 127.0.0.1 / localhost or over HTTPS.
Click "Start Camera" and choose "Allow" when the browser asks.
"""
import ipaddress
import math
from urllib.parse import urlsplit, parse_qs

import cv2
import numpy as np
from flask import Flask, request, render_template_string

# Brand -> official domains. A small sample: verify and extend it.
BRANDS = {
    "paytm": {"paytm.com", "paytm.in"},
    "phonepe": {"phonepe.com"},
    "google": {"google.com", "google.co.in"},
    "amazon": {"amazon.com", "amazon.in"},
    "flipkart": {"flipkart.com"},
    "paypal": {"paypal.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "tk", "gq", "cf"}
BAIT_WORDS = ["kyc", "verify", "reward", "cashback", "lottery", "prize", "refund", "otp", "login", "update"]


# ---------- Decoding ----------

def decode_qr(image_bytes):
    """Decode the first QR code found in an image."""

    if not image_bytes:
        return None

    # Convert uploaded bytes into an image
    img = cv2.imdecode(
        np.frombuffer(image_bytes, np.uint8),
        cv2.IMREAD_GRAYSCALE
    )

    if img is None:
        return None

    # Add white border around QR image
    img = cv2.copyMakeBorder(
        img, 40, 40, 40, 40,
        cv2.BORDER_CONSTANT,
        value=255
    )

    # Initialize QR detector
    detector = cv2.QRCodeDetector()

    # Decode QR code
    try:
        text, points, _ = detector.detectAndDecode(img)
    except (cv2.error, UnicodeDecodeError):
        return None

    if points is None or not text:
        return None

    return text



# ---------- Link checks ----------
def lookalike(host):
    """Return the brand this host seems to imitate, or None."""
    for brand, domains in BRANDS.items():
        if any(host == d or host.endswith("." + d) for d in domains):
            return None  # genuine domain
    labels = host.replace("-", ".").split(".")
    for label in labels:
        fixed = label.replace("rn", "m").replace("0", "o").replace("1", "l").replace("vv", "w")
        for brand in BRANDS:
            if brand in label or brand in fixed:
                return brand
            # exactly one character changed
            if len(label) == len(brand) and sum(a != b for a, b in zip(label, brand)) == 1:
                return brand
    return None


def check_url(url):
    findings = []  # (points, reason)
    try:
        parts = urlsplit(url.replace("\\", "/"))
        host = (parts.hostname or "").rstrip(".")
        parts.port  # raises ValueError if the port is invalid
    except ValueError:
        return [(60, "The link is malformed")]
    if not host:
        return [(60, "The link has no valid website name")]

    if parts.scheme == "http":
        findings.append((25, "Not encrypted (http instead of https)"))
    if "@" in parts.netloc:
        findings.append((50, "Contains '@', which can hide the real destination"))
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = host.isdigit() or host.startswith("0x")
    if is_ip:
        findings.append((45, "Uses a number (IP address) instead of a website name"))
    if not host.isascii() or any(l.startswith("xn--") for l in host.split(".")):
        findings.append((45, "Website name uses unusual characters that can imitate letters"))
    if host in SHORTENERS:
        findings.append((30, "Shortened link: the real destination is hidden"))
    brand = None if is_ip else lookalike(host)
    if brand:
        findings.append((65, f"Looks like '{brand}' but is not on its known official domains"))
    if parts.path.lower().endswith(".apk"):
        findings.append((70, "Downloads an Android app (APK) from outside an app store"))
    if host.split(".")[-1] in RISKY_TLDS:
        findings.append((20, "Domain ending that deserves extra caution"))
    words = [w for w in BAIT_WORDS if w in url.lower()]
    if words:
        findings.append((15, "Contains words common in scams: " + ", ".join(words)))
    if host.count(".") >= 4:
        findings.append((15, "Unusually many subdomains"))
    if len(url) > 100:
        findings.append((10, "Very long link"))
    return findings


# ---------- UPI checks ----------

def check_upi(text):
    """Analyze UPI payment links for potential warning signs."""

    try:
        parts = urlsplit(text)
    except ValueError:
        return {}, [(60, "The payment link is malformed")]
    query = parse_qs(parts.query, keep_blank_values=True)

    def get(key):
        return query.get(key, [""])[0].strip()

    upi_id = get("pa")
    payee = get("pn")
    amount = get("am")

    details = {
        "Payee name (not verified)": payee or "Not given",
        "UPI ID": upi_id or "Missing",
        "Amount": amount or "Not fixed"
    }

    findings = []

    # Validate basic UPI ID structure
    if not upi_id or upi_id.count("@") != 1:
        findings.append(
            (60, "UPI ID is missing or has an invalid basic format")
        )

    # Check duplicate payment parameters
    if any(len(values) > 1 for values in query.values()):
        findings.append(
            (50, "A payment field appears more than once")
        )

    # Check for mandate-related keywords
    if "mandate" in (parts.netloc + parts.path).lower():
        findings.append(
            (40, "Possible AutoPay mandate: review authorization carefully")
        )

    # Check preset amount
    if amount:
        try:
            value = float(amount)
            if not math.isfinite(value):
                raise ValueError
            if value <= 0:
                findings.append(
                    (50, "Payment amount must be greater than zero")
                )
            else:
                findings.append(
                    (15, "Amount is already filled in: verify before payment")
                )
        except ValueError:
            findings.append(
                (40, "Payment amount has an invalid format")
            )

    # Check suspicious payment-related words
    payment_text = (
        payee + " " + get("tn") + " " + upi_id
    ).lower()

    words = [
        word for word in BAIT_WORDS
        if word.lower() in payment_text
    ]

    if words:
        findings.append(
            (35, "Payment text contains suspicious words: "
             + ", ".join(words))
        )

    return details, findings



# ---------- Classification and verdict ----------
def analyse(text):
    text = text.strip()
    low = text.lower()
    details, findings = {}, []

    if low.startswith("upi:"):
        kind = "UPI payment"
        details, findings = check_upi(text)
    elif low.startswith(("http://", "https://")):
        kind = "Website link"
        findings = check_url(text)
    elif low.startswith(("javascript:", "data:", "file:")):
        kind = "Code or file link"
        findings = [(90, "Can run code or access files")]
    elif low.startswith("wifi:"):
        kind = "Wi-Fi network"
        findings = [(30, "Join only if you trust whoever put up this code")]
    elif low.startswith(("sms:", "smsto:", "tel:", "mailto:")):
        kind = "Message, call or email"
        findings = [(30, "Check the recipient and message before sending or calling")]
    elif " " not in text and "." in text.split("/")[0]:
        kind = "Website link (no http/https)"
        findings = check_url("https://" + text)
    else:
        kind = "Plain text or unsupported type"
        findings = [(10, "Read it carefully before acting on it")]

    score = min(sum(points for points, _ in findings), 100)
    verdict = "Dangerous" if score >= 60 else "Suspicious" if score >= 25 else "Low risk"
    advice = "Low risk does not mean safe. Continue only if you trust the source."
    if kind == "UPI payment":
        advice = "You never need to enter your UPI PIN to RECEIVE money. " + advice
    return {"type": kind, "content": text, "details": details, "score": score,
            "verdict": verdict, "reasons": [r for _, r in findings], "advice": advice}
# ---------- Flask Configuration ----------

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


# ---------- Web page ----------

# Result box, used by both image upload and camera scanning
RESULT = """
{% if r %}
<div class="result {{ r.verdict.split()[0] }}">
    <h2>📊 Scan Results</h2>

    <p><b>Verdict:</b> {{ r.verdict }}</p>
    <p><b>Risk Score:</b> {{ r.score }}/100</p>
    <p><b>Content Type:</b> {{ r.type }}</p>
    <p><b>Decoded Content:</b>
        <code>{{ r.content }}</code>
    </p>

    <h3>Security Details</h3>

    {% for k, v in r.details.items() %}
        <p><b>{{ k }}:</b> {{ v }}</p>
    {% endfor %}

    <h3>Warnings</h3>
    <ul>
        {% for x in r.reasons %}
            <li>{{ x }}</li>
        {% else %}
            <li>No warning signs found by these checks.</li>
        {% endfor %}
    </ul>

    <p><b>Recommendation:</b> {{ r.advice }}</p>
</div>
{% endif %}
"""

PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>QR Shield | QR Safety Scanner</title>
<style>
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: 'Segoe UI', sans-serif;
    background: #080d19;
    color: #f1f5f9;
    min-height: 100vh;
}

header {
    padding: 22px 8%;
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid #1e293b;
}

.logo {
    font-size: 25px;
    font-weight: 800;
    color: #38bdf8;
}

.status {
    color: #4ade80;
    font-size: 13px;
}

main {
    max-width: 850px;
    margin: 65px auto;
    padding: 20px;
}

.hero {
    text-align: center;
    margin-bottom: 35px;
}

.hero h1 {
    font-size: 42px;
    margin-bottom: 15px;
}

.hero h1 span {
    color: #38bdf8;
}

.hero p {
    color: #94a3b8;
    line-height: 1.7;
}

.upload-card {
    background: #111827;
    border: 1px solid #263449;
    border-radius: 18px;
    padding: 35px;
    text-align: center;
    box-shadow: 0 15px 45px #0006;
}

.upload-icon {
    font-size: 55px;
    margin-bottom: 15px;
}

.upload-card h2 {
    margin-bottom: 10px;
}

.upload-card p {
    color: #94a3b8;
    font-size: 14px;
    margin-bottom: 25px;
}

input[type="file"] {
    display: block;
    width: 100%;
    padding: 15px;
    background: #0b1220;
    border: 1px dashed #38bdf8;
    border-radius: 10px;
    color: #cbd5e1;
    margin-bottom: 20px;
}

button {
    width: 100%;
    padding: 15px;
    border: none;
    border-radius: 10px;
    background: linear-gradient(90deg, #0284c7, #2563eb);
    color: white;
    font-size: 16px;
    font-weight: 700;
    cursor: pointer;
    transition: 0.3s;
}

button:hover {
    transform: translateY(-2px);
    box-shadow: 0 5px 20px #0284c766;
}

.features {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
    margin-top: 25px;
}

.feature {
    background: #111827;
    border: 1px solid #263449;
    padding: 20px;
    border-radius: 12px;
    text-align: center;
}

.feature h3 {
    color: #38bdf8;
    font-size: 15px;
    margin-bottom: 8px;
}

.feature p {
    color: #94a3b8;
    font-size: 12px;
}

.result {
    background: #111827;
    border: 1px solid #334155;
    padding: 25px;
    border-radius: 15px;
    margin-top: 25px;
    overflow-wrap: anywhere;
}

.Dangerous {
    border-color: #ef4444;
}

.Suspicious {
    border-color: #f59e0b;
}

.Low {
    border-color: #22c55e;
}

.result h2 {
    margin-bottom: 18px;
}

.result p {
    margin: 12px 0;
    color: #cbd5e1;
}

.result ul {
    padding-left: 22px;
    line-height: 1.8;
    margin: 15px 0;
}

.camera-card {
    margin-top: 25px;
}

video {
    width: 100%;
    max-height: 60vh;
    background: #000;
    border-radius: 10px;
    margin-bottom: 15px;
}

[hidden] {
    display: none !important;
}

footer {
    text-align: center;
    padding: 25px;
    color: #64748b;
    font-size: 13px;
}

@media(max-width:600px) {
    .hero h1 {
        font-size: 30px;
    }

    .features {
        grid-template-columns: 1fr;
    }

    .upload-card {
        padding: 22px;
    }
}
</style>
</head>

<body>

<header>
    <div class="logo">🛡 QR SHIELD</div>
    <div class="status">● Security Scanner</div>
</header>

<main>

<section class="hero">
    <h1>Scan Before You <span>Trust</span></h1>
    <p>
        Protect yourself from malicious QR codes.
        Upload a QR image and analyze its content
        with our QR safety scanner.
    </p>
</section>

<section class="upload-card">
    <div class="upload-icon">📷</div>
    <h2>QR Code Security Scanner</h2>
    <p>Upload a QR code image to check for potential security risks.</p>

    <form method="post" enctype="multipart/form-data">
        <input
            type="file"
            name="image"
            accept="image/*"
            required
        >
        <button type="submit">🔍 Analyze QR Code</button>
    </form>
</section>

<section class="upload-card camera-card">
    <h2>Live Camera Scanner</h2>
    <p>Allow camera access, then hold a QR code in front of the camera.</p>
    <video id="video" playsinline muted hidden></video>
    <p id="cameraStatus" role="status">Camera is off.</p>
    <button type="button" id="startBtn">📷 Start Camera</button>
    <button type="button" id="stopBtn" hidden>■ Stop Camera</button>
</section>

<section class="features">
    <div class="feature">
        <h3>🔐 URL Analysis</h3>
        <p>Check URLs for suspicious patterns.</p>
    </div>

    <div class="feature">
        <h3>⚡ Fast Scanning</h3>
        <p>Decode QR images using OpenCV.</p>
    </div>

    <div class="feature">
        <h3>🛡 Risk Detection</h3>
        <p>Identify potential warning signs.</p>
    </div>
</section>

{% if error %}
<div class="result">
    <h2>⚠ Scanner Error</h2>
    <p>{{ error }}</p>
</div>
{% endif %}

<div id="result" aria-live="polite">
__RESULT__
</div>

</main>

<footer>
    QR SHIELD | Cybersecurity Project
    <br><br>
    Educational security analysis tool.
</footer>

<script>
const video = document.getElementById("video");
const startBtn = document.getElementById("startBtn");
const stopBtn = document.getElementById("stopBtn");
const statusText = document.getElementById("cameraStatus");
const resultBox = document.getElementById("result");
const canvas = document.createElement("canvas");

let stream = null;
let session = 0;  // changes on every stop, so old requests are ignored

function stopCamera(message) {
    session++;
    if (stream) stream.getTracks().forEach(track => track.stop());
    stream = null;
    video.srcObject = null;
    video.hidden = true;
    stopBtn.hidden = true;
    startBtn.hidden = false;
    startBtn.disabled = false;
    statusText.textContent = message || "Camera is off.";
}

async function startCamera() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        statusText.textContent =
            "Camera unavailable. Open http://127.0.0.1:5000 or use HTTPS.";
        return;
    }
    startBtn.disabled = true;
    resultBox.innerHTML = "";
    statusText.textContent = "Waiting for camera permission...";
    const mine = ++session;

    try {
        const newStream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: { ideal: "environment" },
                     width: { ideal: 1280 } },
            audio: false
        });
        if (mine !== session) {
            newStream.getTracks().forEach(track => track.stop());
            return;
        }
        stream = newStream;
        video.srcObject = stream;
        video.hidden = false;
        await video.play();
    } catch (err) {
        const messages = {
            NotAllowedError: "Camera access was blocked. Allow it in your browser's site settings, then try again.",
            NotFoundError: "No camera was found on this device.",
            NotReadableError: "The camera is being used by another app."
        };
        stopCamera(messages[err.name] || "Could not start the camera.");
        return;
    }

    startBtn.hidden = true;
    stopBtn.hidden = false;
    statusText.textContent = "Scanning... hold the QR code steady.";
    scanFrame(mine);
}

async function scanFrame(mine) {
    if (mine !== session) return;

    try {
        if (video.videoWidth) {
            const scale = Math.min(1, 1280 / video.videoWidth);
            canvas.width = Math.round(video.videoWidth * scale);
            canvas.height = Math.round(video.videoHeight * scale);
            canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);

            const blob = await new Promise(done => canvas.toBlob(done, "image/jpeg", 0.85));
            const data = new FormData();
            data.append("image", blob, "frame.jpg");

            const response = await fetch("/scan-frame", { method: "POST", body: data });
            if (mine !== session) return;
            if (!response.ok) throw new Error("Server error");

            if (response.status === 200) {
                // The server escapes all decoded text before sending it
                resultBox.innerHTML = await response.text();
                stopCamera("QR code found. Camera stopped.");
                resultBox.scrollIntoView({ behavior: "smooth" });
                return;
            }
        }
    } catch (err) {
        if (mine === session) stopCamera("Scanning failed. Check that the app is still running.");
        return;
    }

    setTimeout(() => scanFrame(mine), 400);
}

startBtn.addEventListener("click", startCamera);
stopBtn.addEventListener("click", () => stopCamera());
window.addEventListener("pagehide", () => stopCamera());
document.querySelector("form").addEventListener("submit", () => stopCamera());
</script>

</body>
</html>
""".replace("__RESULT__", RESULT)


@app.after_request
def security_headers(response):
    response.headers["Permissions-Policy"] = "camera=(self)"  # only this site
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def too_large(_):
    return render_template_string(PAGE, r=None, error="Image is too large (5 MB maximum)."), 413


@app.route("/", methods=["GET", "POST"])
def home():
    result = error = None
    if request.method == "POST":
        file = request.files.get("image")
        text = decode_qr(file.read()) if file else None
        if text:
            result = analyse(text)
        else:
            error = "No readable QR code found. Try a clearer, closer image."
    return render_template_string(PAGE, r=result, error=error)


@app.route("/scan-frame", methods=["POST"])
def scan_frame():
    file = request.files.get("image")
    text = decode_qr(file.read()) if file else None
    if not text:
        return "", 204  # nothing found in this frame yet
    # Send back only the result box (values are still auto-escaped)
    return render_template_string(RESULT, r=analyse(text))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)  # local only, debug off
