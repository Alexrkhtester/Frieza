# ============================================================================
# FILE: frieza/modules/cookie_manipulation.py - COMPLETE VERSION
# ============================================================================
import requests
import urllib3
from http.cookies import SimpleCookie

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class CookieManipulation:
    """
    Advanced cookie manipulation and security testing module.
    Tests for cookie security flags and manipulation vulnerabilities.
    """
    
    def __init__(self, url, print_func=None):
        self.url = url
        self.print_func = print_func or (lambda x, c='white': print(x))
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    def manipulate_cookie(self, cookie_name, cookie_value):
        """
        Manipulate a cookie and return the response.
        
        Args:
            cookie_name: Name of the cookie to set
            cookie_value: Value to set for the cookie
        
        Returns:
            str: Response text
        """
        try:
            self.session.cookies.set(cookie_name, cookie_value)
            response = self.session.get(self.url, timeout=10, verify=False)
            return response.text
        except Exception as e:
            return f"Error: {str(e)}"
    
    def analyze_cookies(self):
        """
        Analyze all cookies for security issues.
        
        Returns:
            dict: Analysis results with security findings
        """
        results = {
            'cookies': [],
            'issues': [],
            'total_cookies': 0,
            'secure_cookies': 0,
            'insecure_cookies': 0
        }
        
        try:
            response = self.session.get(self.url, timeout=10, verify=False)
            results['total_cookies'] = len(response.cookies)
            
            for cookie in response.cookies:
                cookie_info = {
                    'name': cookie.name,
                    'value': cookie.value[:20] + '...' if len(cookie.value) > 20 else cookie.value,
                    'domain': cookie.domain,
                    'path': cookie.path,
                    'secure': cookie.secure,
                    'httponly': cookie.has_nonstandard_attr('HttpOnly'),
                    'samesite': cookie.has_nonstandard_attr('SameSite'),
                    'issues': []
                }
                
                # Check for security issues
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    cookie_info['issues'].append('Missing HttpOnly flag - Vulnerable to XSS cookie theft')
                    results['issues'].append(f"Cookie '{cookie.name}' missing HttpOnly flag")
                
                if not cookie.secure and self.url.startswith('https'):
                    cookie_info['issues'].append('Missing Secure flag on HTTPS site')
                    results['issues'].append(f"Cookie '{cookie.name}' missing Secure flag")
                
                if not cookie.has_nonstandard_attr('SameSite'):
                    cookie_info['issues'].append('Missing SameSite attribute - Vulnerable to CSRF')
                    results['issues'].append(f"Cookie '{cookie.name}' missing SameSite attribute")
                
                # Check if cookie value looks like a session ID
                if len(cookie.value) > 20 and any(c in cookie.name.lower() for c in ['session', 'sess', 'token', 'auth']):
                    cookie_info['is_session'] = True
                else:
                    cookie_info['is_session'] = False
                
                if cookie_info['issues']:
                    results['insecure_cookies'] += 1
                else:
                    results['secure_cookies'] += 1
                
                results['cookies'].append(cookie_info)
        
        except Exception as e:
            results['error'] = str(e)
        
        return results
    
    def test_session_fixation(self):
        """
        Test for session fixation vulnerability.
        
        Returns:
            bool: True if potentially vulnerable
        """
        try:
            # Set a custom session cookie
            test_session_id = 'FRIEZA_TEST_SESSION_12345'
            self.session.cookies.set('PHPSESSID', test_session_id)
            self.session.cookies.set('sessionid', test_session_id)
            self.session.cookies.set('session', test_session_id)
            
            response = self.session.get(self.url, timeout=10, verify=False)
            
            # Check if our session ID was accepted
            for cookie in response.cookies:
                if cookie.value == test_session_id:
                    return True  # Vulnerable!
            
            # Check if it appears in response
            if test_session_id in response.text:
                return True
        
        except Exception:
            pass
        
        return False
    
    def test_privilege_escalation(self):
        """
        Test if privilege can be escalated via cookie manipulation.
        
        Returns:
            dict: Test results
        """
        results = {
            'admin_access': False,
            'role_manipulation': False,
            'tested_cookies': []
        }
        
        # Test various privilege escalation cookies
        test_cookies = {
            'role': ['admin', 'administrator', '1', 'true'],
            'admin': ['1', 'true', 'yes'],
            'isAdmin': ['1', 'true', 'yes'],
            'privilege': ['admin', '9', '99'],
            'access_level': ['admin', '9', '99', '100'],
            'user_role': ['admin', 'administrator'],
            'is_admin': ['1', 'true', 'yes']
        }
        
        for cookie_name, values in test_cookies.items():
            for value in values:
                try:
                    self.session.cookies.set(cookie_name, value)
                    response = self.session.get(self.url, timeout=10, verify=False)
                    
                    # Check for admin indicators in response
                    admin_indicators = ['admin panel', 'admin dashboard', 'administrator',
                                       'admin area', 'control panel', 'manage users',
                                       'administration', 'admin console']
                    
                    response_lower = response.text.lower()
                    for indicator in admin_indicators:
                        if indicator in response_lower:
                            results['admin_access'] = True
                            results['role_manipulation'] = True
                            results['tested_cookies'].append({
                                'cookie': cookie_name,
                                'value': value,
                                'successful': True,
                                'indicator_found': indicator
                            })
                            return results
                    
                    results['tested_cookies'].append({
                        'cookie': cookie_name,
                        'value': value,
                        'successful': False
                    })
                
                except:
                    continue
        
        return results
    
    def test_cookie_injection(self):
        """
        Test for cookie injection vulnerabilities.
        
        Returns:
            dict: Test results
        """
        results = {
            'injectable': False,
            'injection_points': []
        }
        
        # XSS payload in cookie
        xss_payload = "<script>alert('XSS')</script>"
        
        try:
            self.session.cookies.set('test_cookie', xss_payload)
            response = self.session.get(self.url, timeout=10, verify=False)
            
            if xss_payload in response.text:
                results['injectable'] = True
                results['injection_points'].append({
                    'type': 'XSS',
                    'payload': xss_payload,
                    'reflected': True
                })
        except:
            pass
        
        # SQL injection payload in cookie
        sql_payload = "' OR '1'='1"
        
        try:
            self.session.cookies.set('test_cookie', sql_payload)
            response = self.session.get(self.url, timeout=10, verify=False)
            
            sql_errors = ['sql syntax', 'mysql', 'sqlstate', 'syntax error']
            if any(err in response.text.lower() for err in sql_errors):
                results['injectable'] = True
                results['injection_points'].append({
                    'type': 'SQLi',
                    'payload': sql_payload,
                    'error_detected': True
                })
        except:
            pass
        
        return results
    
    def check_cookie_overwrite(self):
        """
        Test if cookies can be overwritten.
        
        Returns:
            bool: True if cookies can be overwritten
        """
        try:
            # Get original cookies
            original_response = self.session.get(self.url, timeout=10, verify=False)
            original_cookies = {c.name: c.value for c in original_response.cookies}
            
            if not original_cookies:
                return False
            
            # Try to overwrite first cookie
            first_cookie_name = list(original_cookies.keys())[0]
            self.session.cookies.set(first_cookie_name, 'FRIEZA_MODIFIED_VALUE')
            
            # Check if overwrite persists
            test_response = self.session.get(self.url, timeout=10, verify=False)
            
            for cookie in test_response.cookies:
                if cookie.name == first_cookie_name and 'FRIEZA_MODIFIED_VALUE' in cookie.value:
                    return True
        
        except:
            pass
        
        return False
    
    def get_cookie_summary(self):
        """
        Get a comprehensive summary of cookie security.
        
        Returns:
            dict: Complete cookie security summary
        """
        summary = {
            'analysis': self.analyze_cookies(),
            'session_fixation': self.test_session_fixation(),
            'privilege_escalation': self.test_privilege_escalation(),
            'injection_vulnerable': self.test_cookie_injection(),
            'overwrite_possible': self.check_cookie_overwrite()
        }
        
        # Calculate risk score
        risk_score = 0
        if summary['session_fixation']:
            risk_score += 25
        if summary['privilege_escalation']['admin_access']:
            risk_score += 40
        if summary['injection_vulnerable']['injectable']:
            risk_score += 20
        if summary['overwrite_possible']:
            risk_score += 15
        
        summary['risk_score'] = risk_score
        summary['risk_level'] = (
            'CRITICAL' if risk_score >= 60 else
            'HIGH' if risk_score >= 40 else
            'MEDIUM' if risk_score >= 20 else
            'LOW'
        )
        
        return summary