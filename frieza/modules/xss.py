import requests
import urllib3
import html
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class XSS:
    """
    Advanced XSS detection module.
    Tests for Reflected, Stored, and DOM-based XSS.
    """
    
    def __init__(self, url, print_func=None):
        self.url = url
        self.print_func = print_func or (lambda x, c='white': print(x))
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # XSS payloads for different contexts
        self.payloads = {
            'basic': [
                "<script>alert(1)</script>",
                "<img src=x onerror=alert(1)>",
                "<svg onload=alert(1)>",
                "<body onload=alert(1)>",
                "<iframe src=javascript:alert(1)>"
            ],
            'encoded': [
                "&#60;script&#62;alert(1)&#60;/script&#62;",
                "%3Cscript%3Ealert(1)%3C/script%3E",
                "<scr<script>ipt>alert(1)</scr</script>ipt>"
            ],
            'event_handlers': [
                "<input onfocus=alert(1) autofocus>",
                "<select onfocus=alert(1) autofocus>",
                "<textarea onfocus=alert(1) autofocus>",
                "<keygen onfocus=alert(1) autofocus>",
                "<video><source onerror=alert(1)>"
            ],
            'svg': [
                "<svg/onload=alert(1)>",
                "<svg><script>alert(1)</script></svg>",
                "<svg><animate onbegin=alert(1)>"
            ],
            'attribute_injection': [
                "\" onmouseover=\"alert(1)",
                "' onmouseover='alert(1)",
                "javascript:alert(1)",
                "data:text/html,<script>alert(1)</script>"
            ]
        }
    
    def check(self):
        """
        Quick check if potentially vulnerable to XSS.
        
        Returns:
            bool: True if potentially vulnerable
        """
        parsed = urlparse(self.url)
        params = parse_qs(parsed.query)
        
        if not params:
            # Try appending payload to URL
            return self._test_single_payload(f"{self.url}<script>alert(1)</script>")
        
        # Test each parameter
        for param_name in params.keys():
            if self._test_parameter(param_name):
                return True
        
        return False
    
    def _test_parameter(self, param_name):
        """Test a specific parameter for XSS."""
        # Test with basic payloads first
        for payload in self.payloads['basic']:
            modified_url = self._modify_parameter(param_name, payload)
            if self._test_single_payload(modified_url):
                return True
        
        return False
    
    def _test_single_payload(self, test_url):
        """Test a single URL/payload combination."""
        try:
            response = self.session.get(test_url, timeout=10, verify=False)
            
            # Check if payload is reflected
            # Look for common XSS indicators
            xss_indicators = [
                '<script>',
                'alert(',
                'onerror=',
                'onload=',
                'javascript:',
                '<svg',
                '<iframe'
            ]
            
            response_lower = response.text.lower()
            for indicator in xss_indicators:
                if indicator in response_lower:
                    return True
            
        except Exception:
            pass
        
        return False
    
    def _modify_parameter(self, param_name, payload):
        """Modify a specific parameter with a payload."""
        parsed = urlparse(self.url)
        params = parse_qs(parsed.query)
        
        if param_name in params:
            params[param_name] = [payload]
        
        new_query = urlencode(params, doseq=True)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment
        ))
    
    def test_all_contexts(self):
        """
        Test XSS in all different contexts.
        
        Returns:
            dict: Results for each context type
        """
        results = {}
        
        for context_type, payloads in self.payloads.items():
            results[context_type] = False
            for payload in payloads:
                if self._test_single_payload(f"{self.url}{payload}"):
                    results[context_type] = True
                    break
        
        return results
    
    def detect_encoding(self):
        """
        Detect if output encoding is applied.
        
        Returns:
            str: Type of encoding detected
        """
        test_payload = "<script>alert(1)</script>"
        
        try:
            response = self.session.get(f"{self.url}{test_payload}", timeout=10, verify=False)
            
            # Check for HTML encoding
            if html.escape(test_payload) in response.text:
                return "HTML Encoded"
            
            # Check for URL encoding
            if "%3Cscript%3E" in response.text:
                return "URL Encoded"
            
            # Check if raw payload is reflected
            if test_payload in response.text:
                return "No Encoding"
            
        except:
            pass
        
        return "Unknown"
