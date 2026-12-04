# QR Shield - QR Code Safety Scanner

A web app that checks what is inside a QR code **without opening the link**.

## Features
- QR image upload
- Live camera scanning
- Warning-sign checks for website links and UPI payment links
- Risk score (0-100) with a verdict: Low risk, Suspicious or Dangerous

## Tech Stack
Python, Flask, OpenCV, NumPy, HTML, CSS, JavaScript

## Installation
```bash
python3 -m venv venv
source venv/bin/activate
pip install flask opencv-python-headless numpy
```

## Usage
```bash
python qr_scanner.py
```
Open `http://127.0.0.1:5000` in your browser. Upload a QR image, or click **Start Camera** and allow camera access.

## Testing
```bash
python make_test_qr.py
```
Upload the images from the `test_qr` folder. They contain only fake or example addresses.
## Live Demo
[Open QR Shield](https://aapka-app.onrender.com)

Note: Free hosting par pehli baar khulne mein thoda time lag sakta hai.
Apne personal payment ya Wi-Fi QR upload na karein.

## How It Works
1. The QR code is decoded from an image or camera frame
2. The content type is identified
3. Rule-based checks look for warning signs
4. Points are added into a score, capped at 100 (60+ Dangerous, 25+ Suspicious, otherwise Low risk)

## Limitations
- Pattern-based checks only, with no live threat database
- "Low risk" does not mean safe
- The list of known brands is small
- Built for educational purposes

## Author
Deepak Maurya

