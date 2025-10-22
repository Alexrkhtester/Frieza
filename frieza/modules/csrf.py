# ============================================================================
# FILE: frieza/modules/csrf.py - COMPLETE VERSION (Detection Module)
# ============================================================================
import requests
import urllib3
import re
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class CSRF:
    """
    Advanced CSRF (Cross-Site Request Forgery) detection module.
    Checks for missing CSRF tokens in forms and other protections.
    """
    
    def __init__(self, url, print_func=None):
        self.url = url
        self.print_func = print_func or (lambda x, c='white': print(x))
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # Common CSRF token names
        self.csrf_token_names = [
            'csrf_token', 'csrftoken', '_token', 'token',
            'authenticity_token', '_csrf', 'csrf', 'xsrf',
            '_xsrf', 'xsrf_token', '__RequestVerificationToken',
            'anti_csrf_token', 'CSRFToken', 'csrf-token'
        ]
    
    def check(self):
        """
        Quick check if forms lack CSRF protection.
        
        Returns:
            bool: True if vulnerable (forms without CSRF tokens found)
        """
        try:
            response = self.session.get(self.url, timeout=10, verify=False)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Find all forms
            forms = soup.find_all('form')
            
            if not forms:
                return False  # No forms to test
            
            # Check each form
            for form in forms:
                method = form.get('method', 'get').lower()
                
                # Only POST forms need CSRF protection
                if method == 'post':
                    if not self._has_csrf_token(form):
                        return True  # Vulnerable!
            
        except Exception:
            pass
        
        return False
    
    def _has_csrf_token(self, form):
        """Check if a form has a CSRF token."""
        # Check for hidden input fields with CSRF token names
        inputs = form.find_all('input', type='hidden')
        
        for input_field in inputs:
            name = input_field.get('name', '').lower()
            
            # Check if name matches any known CSRF token pattern
            for token_name in self.csrf_token_names:
                if token_name.lower() in name:
                    return True
        
        return False
    
    def analyze_forms(self):
        """
        Detailed analysis of all forms on the page.
        
        Returns:
            dict: Analysis results with vulnerable forms
        """
        results = {
            'total_forms': 0,
            'post_forms': 0,
            'vulnerable_forms': [],
            'protected_forms': []
        }
        
        try:
            response = self.session.get(self.url, timeout=10, verify=False)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            forms = soup.find_all('form')
            results['total_forms'] = len(forms)
            
            for idx, form in enumerate(forms):
                method = form.get('method', 'get').lower()
                action = form.get('action', '')
                
                if method == 'post':
                    results['post_forms'] += 1
                    
                    form_info = {
                        'index': idx,
                        'action': action,
                        'method': method,
                        'has_csrf': self._has_csrf_token(form)
                    }
                    
                    if form_info['has_csrf']:
                        results['protected_forms'].append(form_info)
                    else:
                        results['vulnerable_forms'].append(form_info)
        
        except Exception as e:
            results['error'] = str(e)
        
        return results
    
    def generate_poc(self, form_action, form_data):
        """
        Generate a CSRF Proof-of-Concept HTML.
        
        Args:
            form_action: Target form action URL
            form_data: Dictionary of form fields
        
        Returns:
            str: HTML PoC code
        """
        # Generate hidden input fields
        inputs = ""
        for field_name, field_value in form_data.items():
            inputs += f'        <input type="hidden" name="{field_name}" value="{field_value}" />\n'
        
        poc_html = f"""<!DOCTYPE html>
<html>
<head>
    <title>CSRF Proof of Concept</title>
</head>
<body>
    <h1>CSRF PoC - Auto-submitting...</h1>
    <form id="csrfForm" action="{form_action}" method="POST">
{inputs}
        <input type="submit" value="Submit Request" />
    </form>
    <script>
        // Auto-submit the form
        document.getElementById('csrfForm').submit();
    </script>
</body>
</html>"""
        
        return poc_html