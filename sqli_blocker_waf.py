#!/usr/bin/env python3
"""
SQLi-Blocker-WAF - Real-time SQL Injection Web Application Firewall
Acts as reverse proxy to detect and block SQL injection attacks
"""

from flask import Flask, request, Response, jsonify
import hashlib
import logging
import os
import re
import secrets
import time
import uuid
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus, urlencode

import requests

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("WAF_MAX_BODY_BYTES", "1048576"))
REQUEST_TIMEOUT = float(os.getenv("WAF_REQUEST_TIMEOUT", "10"))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('sqli_blocker.log'),
        logging.StreamHandler()
    ]
)

class SQLiDetector:
    """SQL Injection detection engine"""
    
    def __init__(self):
        # SQL injection patterns
        self.sqli_patterns = [
            # Union-based
            r"union\s+(all\s+)?select",
            r"union\s+(distinct\s+)?select",
            
            # Boolean-based blind
            r"(and|or)\s+\d+\s*=\s*\d+",
            r"(and|or)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",
            r"'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?",
            
            # Time-based blind
            r"(sleep|benchmark|waitfor delay)\s*\(",
            r"pg_sleep\s*\(",
            
            # Error-based
            r"(extractvalue|updatexml|exp)\s*\(",
            r"convert\s*\(\s*int",
            
            # Stacked queries
            r";\s*(drop|delete|update|insert|exec|execute)\s+",
            
            # Comment injection
            r"--\s*$",
            r"/\*.*\*/",
            r"#.*$",
            
            # Common SQLi keywords
            r"\b(select|insert|update|delete|drop|create|alter)\b.*\b(from|into|where|table)\b",
            
            # Special characters
            r"'.*(\bor\b|\band\b).*'",
            r"\".*(\bor\b|\band\b).*\"",
            
            # Hex encoding
            r"0x[0-9a-f]+",
            
            # Information schema
            r"information_schema",
            r"sysobjects|syscolumns",
            
            # Authentication bypass
            r"'\s*or\s*'1'\s*=\s*'1",
            r"'\s*or\s*1\s*=\s*1\s*--",
            r"admin'\s*--",
            r"' or 1=1--",
        ]
        
        # Compile patterns for efficiency
        self.compiled_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in self.sqli_patterns
        ]
        
        # Rate limiting
        self.request_counts = defaultdict(list)
        self.rate_limit = 100  # requests per minute
        
        # Statistics
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'sqli_attempts': 0
        }
    
    def detect_sqli(self, input_string):
        """Detect SQL injection in input string"""
        if not input_string:
            return False, None
        
        # Decode repeatedly enough to catch common double-encoding without
        # allowing unbounded work on attacker-controlled input.
        decoded = input_string
        for _ in range(2):
            next_value = unquote_plus(decoded)
            if next_value == decoded:
                break
            decoded = next_value

        # Check against patterns
        for i, pattern in enumerate(self.compiled_patterns):
            if pattern.search(decoded):
                return True, self.sqli_patterns[i]
        
        return False, None
    
    def check_request(self, request_obj):
        """Check entire HTTP request for SQL injection"""
        threats = []
        
        # Check URL parameters
        for param, value in request_obj.args.items():
            is_sqli, pattern = self.detect_sqli(str(value))
            if is_sqli:
                threats.append({
                    'location': 'query_param',
                    'parameter': param,
                    'value': value,
                    'pattern': pattern
                })
        
        # Check request bodies for all methods that may carry content. The
        # recursive JSON walk avoids crashes on arrays and scalar JSON values.
        if request_obj.method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
            try:
                if request_obj.is_json:
                    data = request_obj.get_json(silent=True)

                    def walk_json(value, location='json_body'):
                        if isinstance(value, dict):
                            for key, nested in value.items():
                                yield from walk_json(nested, f'{location}.{str(key)[:128]}')
                        elif isinstance(value, list):
                            for index, nested in enumerate(value[:256]):
                                yield from walk_json(nested, f'{location}[{index}]')
                        else:
                            yield location, value

                    for location, value in walk_json(data):
                        is_sqli, pattern = self.detect_sqli(str(value))
                        if is_sqli:
                            threats.append({
                                'location': 'json_body',
                                'parameter': location,
                                'value': value,
                                'pattern': pattern,
                            })
                else:
                    for param, value in request_obj.form.items():
                        is_sqli, pattern = self.detect_sqli(str(value))
                        if is_sqli:
                            threats.append({
                                'location': 'form_data',
                                'parameter': param,
                                'value': value,
                                'pattern': pattern,
                            })
            except (TypeError, ValueError):
                logging.debug('Unable to inspect request body', exc_info=True)
        
        # Check headers (especially User-Agent, Referer)
        suspicious_headers = ['User-Agent', 'Referer', 'Cookie']
        for header in suspicious_headers:
            value = request_obj.headers.get(header, '')
            is_sqli, pattern = self.detect_sqli(value)
            if is_sqli:
                threats.append({
                    'location': 'header',
                    'parameter': header,
                    'value': value,
                    'pattern': pattern
                })
        
        return threats
    
    def check_rate_limit(self, client_ip):
        """Check if client exceeds rate limit"""
        now = time.time()
        minute_ago = now - 60
        
        # Clean old requests
        self.request_counts[client_ip] = [
            req_time for req_time in self.request_counts[client_ip]
            if req_time > minute_ago
        ]
        
        # Add current request
        self.request_counts[client_ip].append(now)
        
        # Check limit
        if len(self.request_counts[client_ip]) > self.rate_limit:
            return False
        
        return True


# Initialize detector
detector = SQLiDetector()

# Backend server configuration
BACKEND_SERVER = "http://localhost:8080"  # Change to your backend


@app.before_request
def waf_filter():
    """WAF filtering on all requests"""
    
    detector.stats['total_requests'] += 1
    client_ip = request.remote_addr or 'unknown'
    
    # Rate limiting
    if not detector.check_rate_limit(client_ip):
        logging.warning(f"Rate limit exceeded: {client_ip}")
        return jsonify({
            'error': 'Too many requests',
            'message': 'Rate limit exceeded'
        }), 429
    
    # SQL injection detection
    threats = detector.check_request(request)
    
    if threats:
        detector.stats['blocked_requests'] += 1
        detector.stats['sqli_attempts'] += 1
        
        # Log attack
        log_attack(client_ip, request, threats)
        
        # Block request
        return jsonify({
            'error': 'Security Violation',
            'message': 'SQL injection attempt detected and blocked',
            'incident_id': uuid.uuid4().hex
        }), 403


def log_attack(client_ip, request_obj, threats):
    """Log SQL injection attack"""
    
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    logging.warning("SQL injection attempt blocked")
    logging.warning("time=%s client_ip=%s method=%s path=%s", timestamp, client_ip, request_obj.method, request_obj.path)

    for threat in threats:
        value = str(threat.get('value', ''))
        fingerprint = hashlib.sha256(value.encode('utf-8', errors='replace')).hexdigest()[:16]
        logging.warning(
            "location=%s parameter=%s value_length=%d value_fingerprint=%s pattern=%s",
            str(threat.get('location', ''))[:64],
            str(threat.get('parameter', ''))[:128],
            len(value),
            fingerprint,
            str(threat.get('pattern', ''))[:128],
        )


@app.route('/', defaults={'path': ''})
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def proxy(path):
    """Proxy requests to backend server"""
    
    # Build a correctly encoded backend URL while preserving repeated query keys.
    url = f"{BACKEND_SERVER.rstrip('/')}/{path.lstrip('/')}"
    query = urlencode(request.args.items(multi=True))
    if query:
        url = f"{url}?{query}"

    # Do not forward hop-by-hop headers or the public Host header to the backend.
    hop_by_hop = {
        'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailers', 'transfer-encoding', 'upgrade', 'host',
    }
    headers = {key: value for key, value in request.headers if key.lower() not in hop_by_hop}

    try:
        resp = requests.request(
            request.method,
            url,
            headers=headers,
            data=request.get_data(cache=False),
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        response_headers = {
            key: value for key, value in resp.headers.items()
            if key.lower() not in hop_by_hop and key.lower() not in {'content-encoding', 'content-length'}
        }
        return Response(resp.content, status=resp.status_code, headers=response_headers)

    except requests.exceptions.RequestException as exc:
        logging.error("Backend connection error: %s", exc)
        return jsonify({
            'error': 'Backend Error',
            'message': 'Could not connect to backend server'
        }), 502


@app.route('/_waf/stats')
def waf_stats():
    """WAF statistics dashboard, protected when WAF_STATS_TOKEN is configured."""
    configured_token = os.getenv('WAF_STATS_TOKEN')
    supplied_token = request.headers.get('X-WAF-Stats-Token')
    if configured_token and not secrets.compare_digest(supplied_token or '', configured_token):
        return jsonify({'error': 'Not found'}), 404

    return jsonify({
        'total_requests': detector.stats['total_requests'],
        'blocked_requests': detector.stats['blocked_requests'],
        'sqli_attempts': detector.stats['sqli_attempts'],
        'block_rate': f"{(detector.stats['blocked_requests'] / max(detector.stats['total_requests'], 1)) * 100:.2f}%",
        'active_ips': len(detector.request_counts)
    })


@app.route('/_waf/health')
def waf_health():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})


def create_vulnerable_test_app():
    """Create a vulnerable test application for demonstration"""
    
    test_code = '''#!/usr/bin/env python3
"""
Vulnerable Test Application - DO NOT USE IN PRODUCTION!
This is intentionally vulnerable for testing the WAF
"""

from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

# Create vulnerable database
def init_db():
    conn = sqlite3.connect('vulnerable.db')
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)""")
    c.execute("INSERT OR IGNORE INTO users VALUES (1, 'admin', 'admin123', 'admin')")
    c.execute("INSERT OR IGNORE INTO users VALUES (2, 'user', 'user123', 'user')")
    conn.commit()
    conn.close()

init_db()

@app.route('/login', methods=['POST'])
def vulnerable_login():
    """Intentionally vulnerable login endpoint"""
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    
    # VULNERABLE: Direct SQL injection
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    
    conn = sqlite3.connect('vulnerable.db')
    c = conn.cursor()
    
    try:
        c.execute(query)  # DANGER: SQL Injection!
        user = c.fetchone()
        
        if user:
            return jsonify({'success': True, 'message': 'Login successful', 'role': user[3]})
        else:
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/users')
def get_users():
    """Another vulnerable endpoint"""
    user_id = request.args.get('id', '1')
    
    # VULNERABLE: SQL injection in query parameter
    query = f"SELECT username, role FROM users WHERE id = {user_id}"
    
    conn = sqlite3.connect('vulnerable.db')
    c = conn.cursor()
    
    try:
        c.execute(query)  # DANGER!
        users = c.fetchall()
        return jsonify({'users': users})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

if __name__ == '__main__':
    app.run(port=8080, debug=True)
'''
    
    with open('vulnerable_test_app.py', 'w') as f:
        f.write(test_code)
    
    print("[+] Created vulnerable test application: vulnerable_test_app.py")
    print("[*] Run it with: python vulnerable_test_app.py")


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description="SQLi-Blocker-WAF - SQL Injection Firewall")
    parser.add_argument('--port', type=int, default=5000, help='WAF port (default: 5000)')
    parser.add_argument('--backend', default='http://localhost:8080', help='Backend server URL')
    parser.add_argument('--rate-limit', type=int, default=100, help='Requests per minute limit')
    parser.add_argument('--stats-token', help='Token required for /_waf/stats')
    parser.add_argument('--create-test-app', action='store_true', help='Create vulnerable test app')
    
    args = parser.parse_args()
    
    if args.stats_token:
        os.environ['WAF_STATS_TOKEN'] = args.stats_token

    if args.create_test_app:
        create_vulnerable_test_app()
        print("\n[*] Test the WAF:")
        print("  1. Start backend: python vulnerable_test_app.py")
        print("  2. Start WAF: python sqli_blocker_waf.py")
        print("  3. Try SQLi: curl -X POST http://localhost:5000/login -d \"username=admin' OR '1'='1&password=x\"")
        exit(0)
    
    BACKEND_SERVER = args.backend
    detector.rate_limit = args.rate_limit
    
    print("="*70)
    print("SQLi-Blocker-WAF - SQL Injection Protection")
    print("="*70)
    print(f"WAF Port: {args.port}")
    print(f"Backend Server: {BACKEND_SERVER}")
    print(f"Rate Limit: {args.rate_limit} req/min")
    print(f"Statistics: http://localhost:{args.port}/_waf/stats")
    print("="*70 + "\n")
    
    app.run(host='127.0.0.1', port=args.port, debug=False)
