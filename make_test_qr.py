"""Harmless test QR codes for QR Shield. Addresses are reserved or fake."""
import os
import cv2

TESTS = {
    "1_low_risk": "https://example.com",
    "2_suspicious_http_kyc": "http://example.com/kyc",
    "3_dangerous_lookalike": "http://paytm-kyc.example/verify",
    "4_dangerous_ip_apk": "http://192.0.2.1/test.apk",
    "5_dangerous_at_sign": "http://google.com@example.invalid/login",
    "6_upi_scam_words": "upi://pay?pa=reward@invalid&pn=Test+Prize&am=1",
}

os.makedirs("test_qr", exist_ok=True)
encoder = cv2.QRCodeEncoder.create()

for name, text in TESTS.items():
    img = encoder.encode(text)
    img = cv2.resize(img, None, fx=10, fy=10, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    cv2.imwrite(f"test_qr/{name}.png", img)
    print("Created", name, "->", text)
