# 🔐 Website Security Scanner

A Python-based security scanning tool built to detect 
common web vulnerabilities.

## 👨‍💻 About
Built by Saksham as part of ethical security research.
This tool was inspired by discovering real vulnerabilities 
on iitk.ac.in which were responsibly disclosed and 
acknowledged by Prof. Indranil Saha, IIT Kanpur.

## 🔍 What It Checks
- Missing HSTS Header
- Clickjacking (X-Frame-Options)
- Session Hijacking (HttpOnly Cookie Flag)
- CSRF Attacks (SameSite Flag)
- Content Security Policy (XSS Protection)
- SSL/TLS Certificate Validity
- Server Information Leakage

## 🚀 How to Run
1. Install Python from https://python.org
2. Download security_scanner.py
3. Open terminal and run:
   python security_scanner.py
4. Enter any website URL when prompted

## ⚠️ Disclaimer
Use only on websites you own or have written 
permission to test. Unauthorized scanning is 
illegal under India's IT Act 2000.

## 📧 Responsible Disclosure
Vulnerabilities discovered using this methodology 
were responsibly reported to IIT Kanpur IT team 
and acknowledged by faculty.
