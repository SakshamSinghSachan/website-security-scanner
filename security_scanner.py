#!/usr/bin/env python3
"""
Website Security Scanner
Built by Saksham | Inspired by real vulnerability discovery on iitk.ac.in
"""

import urllib.request
import urllib.error
import ssl
import socket
import json
from datetime import datetime

def print_banner():
    print("""
╔══════════════════════════════════════════════════════╗
║         WEBSITE SECURITY SCANNER v1.0                ║
║         Built by Saksham | Ethical Use Only          ║
╚══════════════════════════════════════════════════════╝
    """)

def check_headers(url):
    """Check HTTP security headers"""
    print(f"\n[*] Scanning: {url}")
    print("=" * 55)
    
    results = {}
    
    try:
        # Create SSL context that doesn't verify (to still scan sites with SSL issues)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        req = urllib.request.Request(url, headers={'User-Agent': 'SecurityScanner/1.0'})
        response = urllib.request.urlopen(req, context=ctx, timeout=10)
        headers = dict(response.headers)
        
        print("\n📋 SECURITY HEADERS CHECK")
        print("-" * 55)
        
        # 1. Strict-Transport-Security (HSTS)
        hsts = headers.get('Strict-Transport-Security', None)
        if hsts:
            print(f"  ✅ HSTS Header         : FOUND — {hsts[:50]}")
            results['hsts'] = 'PASS'
        else:
            print(f"  ❌ HSTS Header         : MISSING — Site may be vulnerable to downgrade attacks")
            results['hsts'] = 'FAIL'

        # 2. X-Frame-Options
        xfo = headers.get('X-Frame-Options', None)
        valid_xfo = ['DENY', 'SAMEORIGIN']
        if xfo and xfo.upper() in valid_xfo:
            print(f"  ✅ X-Frame-Options     : FOUND — {xfo}")
            results['xfo'] = 'PASS'
        elif xfo:
            print(f"  ⚠️  X-Frame-Options     : INVALID VALUE ({xfo}) — Clickjacking risk!")
            results['xfo'] = 'WARN'
        else:
            print(f"  ❌ X-Frame-Options     : MISSING — Clickjacking vulnerability!")
            results['xfo'] = 'FAIL'

        # 3. X-Content-Type-Options
        xcto = headers.get('X-Content-Type-Options', None)
        if xcto and xcto.lower() == 'nosniff':
            print(f"  ✅ X-Content-Type      : FOUND — {xcto}")
            results['xcto'] = 'PASS'
        else:
            print(f"  ❌ X-Content-Type      : MISSING — MIME sniffing attack possible")
            results['xcto'] = 'FAIL'

        # 4. Content-Security-Policy
        csp = headers.get('Content-Security-Policy', None)
        if csp:
            if 'unsafe-inline' in csp or 'unsafe-eval' in csp:
                print(f"  ⚠️  Content-Sec-Policy  : WEAK — Contains unsafe-inline/unsafe-eval")
                results['csp'] = 'WARN'
            else:
                print(f"  ✅ Content-Sec-Policy  : FOUND & STRONG")
                results['csp'] = 'PASS'
        else:
            print(f"  ❌ Content-Sec-Policy  : MISSING — XSS attacks not mitigated")
            results['csp'] = 'FAIL'

        # 5. Referrer-Policy
        rp = headers.get('Referrer-Policy', None)
        if rp:
            print(f"  ✅ Referrer-Policy     : FOUND — {rp}")
            results['rp'] = 'PASS'
        else:
            print(f"  ❌ Referrer-Policy     : MISSING — User data may leak via referrer")
            results['rp'] = 'FAIL'

        # 6. Permissions-Policy
        pp = headers.get('Permissions-Policy', None)
        if pp:
            print(f"  ✅ Permissions-Policy  : FOUND")
            results['pp'] = 'PASS'
        else:
            print(f"  ⚠️  Permissions-Policy  : MISSING — Camera/mic access not restricted")
            results['pp'] = 'WARN'

        # 7. Cookie Check
        print("\n🍪 COOKIE SECURITY CHECK")
        print("-" * 55)
        cookies = response.headers.get_all('Set-Cookie') if hasattr(response.headers, 'get_all') else []
        set_cookie = headers.get('Set-Cookie', None)
        
        if set_cookie:
            if 'HttpOnly' in set_cookie:
                print(f"  ✅ HttpOnly Flag       : SET — Cookie safe from JS access")
                results['httponly'] = 'PASS'
            else:
                print(f"  ❌ HttpOnly Flag       : MISSING — Session hijacking risk!")
                results['httponly'] = 'FAIL'
            
            if 'Secure' in set_cookie:
                print(f"  ✅ Secure Flag         : SET — Cookie only sent over HTTPS")
                results['secure'] = 'PASS'
            else:
                print(f"  ❌ Secure Flag         : MISSING — Cookie sent over HTTP too!")
                results['secure'] = 'FAIL'
            
            if 'SameSite' in set_cookie:
                print(f"  ✅ SameSite Flag       : SET — CSRF protection active")
                results['samesite'] = 'PASS'
            else:
                print(f"  ❌ SameSite Flag       : MISSING — CSRF attack possible!")
                results['samesite'] = 'FAIL'
        else:
            print(f"  ℹ️  No cookies set on this page")
            results['cookies'] = 'N/A'

        # 8. Server Info Leakage
        print("\n🔍 SERVER INFORMATION CHECK")
        print("-" * 55)
        server = headers.get('Server', None)
        if server:
            print(f"  ⚠️  Server Header       : EXPOSED — '{server}' (hides version info ideally)")
            results['server'] = 'WARN'
        else:
            print(f"  ✅ Server Header       : HIDDEN — Good practice!")
            results['server'] = 'PASS'

        x_powered = headers.get('X-Powered-By', None)
        if x_powered:
            print(f"  ⚠️  X-Powered-By        : EXPOSED — '{x_powered}' (reveals tech stack)")
            results['xpowered'] = 'WARN'
        else:
            print(f"  ✅ X-Powered-By        : HIDDEN — Good practice!")
            results['xpowered'] = 'PASS'

    except urllib.error.URLError as e:
        print(f"  ❌ Could not connect to {url}: {e.reason}")
        return None
    except Exception as e:
        print(f"  ❌ Error: {str(e)}")
        return None

    return results

def check_ssl(hostname):
    """Check SSL certificate"""
    print("\n🔒 SSL/TLS CHECK")
    print("-" * 55)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                
                print(f"  ✅ SSL Certificate     : VALID")
                print(f"  ✅ TLS Version         : {tls_version}")
                
                # Check expiry
                expire_date = cert.get('notAfter', '')
                print(f"  ℹ️  Expires             : {expire_date}")
                
                # Check subject
                subject = dict(x[0] for x in cert.get('subject', []))
                print(f"  ℹ️  Issued To           : {subject.get('commonName', 'Unknown')}")
                return True
    except ssl.SSLCertVerificationError:
        print(f"  ❌ SSL Certificate     : INVALID or SELF-SIGNED")
        return False
    except Exception as e:
        print(f"  ❌ SSL Check Failed    : {str(e)}")
        return False

def calculate_score(results):
    """Calculate security score"""
    if not results:
        return 0
    
    score = 100
    deductions = {
        'hsts': 15,
        'xfo': 20,
        'xcto': 10,
        'csp': 15,
        'rp': 5,
        'httponly': 30,
        'secure': 10,
        'samesite': 10,
    }
    
    for check, deduction in deductions.items():
        if results.get(check) == 'FAIL':
            score -= deduction
        elif results.get(check) == 'WARN':
            score -= deduction // 2
    
    return max(0, score)

def generate_report(url, results, ssl_ok):
    """Generate final report"""
    print("\n" + "=" * 55)
    print("📊 FINAL SECURITY REPORT")
    print("=" * 55)
    
    score = calculate_score(results)
    
    print(f"\n  🌐 Website   : {url}")
    print(f"  📅 Scanned   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  🔒 SSL       : {'✅ Valid' if ssl_ok else '❌ Invalid'}")
    
    # Score with color indication
    if score >= 80:
        grade = "A — SECURE"
        symbol = "🟢"
    elif score >= 60:
        grade = "B — MODERATE"
        symbol = "🟡"
    elif score >= 40:
        grade = "C — NEEDS IMPROVEMENT"
        symbol = "🟠"
    else:
        grade = "F — CRITICAL ISSUES"
        symbol = "🔴"
    
    print(f"\n  {symbol} Score      : {score}/100")
    print(f"  📝 Grade      : {grade}")
    
    # Vulnerabilities found
    vulnerabilities = []
    for check, status in results.items():
        if status == 'FAIL':
            vuln_names = {
                'hsts': 'Missing HSTS Header',
                'xfo': 'Clickjacking (X-Frame-Options)',
                'xcto': 'MIME Sniffing Attack',
                'csp': 'Missing Content Security Policy',
                'rp': 'Missing Referrer Policy',
                'httponly': 'Session Hijacking (No HttpOnly)',
                'secure': 'Insecure Cookie Transmission',
                'samesite': 'CSRF Attack (No SameSite)',
            }
            if check in vuln_names:
                vulnerabilities.append(vuln_names[check])
    
    if vulnerabilities:
        print(f"\n  ⚠️  VULNERABILITIES FOUND ({len(vulnerabilities)}):")
        for v in vulnerabilities:
            print(f"     • {v}")
    else:
        print(f"\n  ✅ No critical vulnerabilities found!")
    
    print("\n" + "=" * 55)
    print("  ⚠️  DISCLAIMER: Use only on websites you own or")
    print("  have permission to test. Unauthorized scanning")
    print("  is illegal under India's IT Act 2000.")
    print("=" * 55)

def main():
    print_banner()
    
    url = input("Enter website URL to scan (e.g. https://example.com): ").strip()
    
    if not url.startswith('http'):
        url = 'https://' + url
    
    # Extract hostname
    hostname = url.replace('https://', '').replace('http://', '').split('/')[0]
    
    # Run checks
    results = check_headers(url)
    ssl_ok = check_ssl(hostname)
    
    if results is not None:
        generate_report(url, results, ssl_ok)
    else:
        print("\n❌ Scan failed. Please check the URL and try again.")

if __name__ == "__main__":
    main()
