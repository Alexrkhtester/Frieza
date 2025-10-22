import os
import json
import csv
import re
import logging
import traceback
from datetime import datetime
from urllib.parse import urlparse
from html import escape
import hashlib
from colorama import Fore, Style

# configure basic logging for CLI runs
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s: %(message)s')

def handle_exception(e, context=None):
    """Central exception handler: logs traceback and context, then re-raises."""
    if context:
        logging.exception("Exception in %s: %s", context, e)
    else:
        logging.exception("Unhandled exception: %s", e)
    # Re-raise so callers can handle or tests can catch failures.
    raise


def print_colored(text, color='white'):
    """Enhanced colored print helper."""
    colors = {
        'red': Fore.RED,
        'green': Fore.GREEN,
        'yellow': Fore.YELLOW,
        'blue': Fore.BLUE,
        'magenta': Fore.MAGENTA,
        'cyan': Fore.CYAN,
        'white': Fore.WHITE
    }
    print(colors.get(color, Fore.WHITE) + str(text) + Style.RESET_ALL)

def create_directory(path):
    """
    Create directory if it doesn't exist.
    
    Args:
        path: Directory path to create
    
    Returns:
        bool: True if created, False if already exists
    """
    if not os.path.exists(path):
        os.makedirs(path)
        return True
    return False


def save_results_json(results, output_dir='output', filename=None):
    """
    Save scan results to JSON file.
    
    Args:
        results: Results dictionary to save
        output_dir: Output directory path
        filename: Custom filename (optional)
    
    Returns:
        str: Path to saved file
    """
    create_directory(output_dir)
    
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_results_{timestamp}.json'
   try:
        filename = sanitize_filename(filename)
    except Exception:
        pass

    filepath = os.path.join(output_dir, filename)
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    return filepath

def save_results_csv(results, output_dir='output', filename=None):
    """
    Save scan results to CSV file.
    
    Args:
        results: Results dictionary to save
        output_dir: Output directory path
        filename: Custom filename (optional)
    
    Returns:
        str: Path to saved file
    """
    create_directory(output_dir)
    if not isinstance(results, dict):
        results = {}
    
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_results_{timestamp}.csv'
    
    filename = sanitize_filename(filename)
    filepath = os.path.join(output_dir, filename)

    with open(filepath, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['URL', 'Vulnerability', 'Status', 'Parameter', 'Payload', 'Evidence'])
        
        for url, vulns in results.items():
            if not isinstance(vulns, dict):
                continue
            for vuln_type, finding in vulns.items():
                if isinstance(finding, bool):
                    status = 'VULNERABLE' if finding else 'SAFE'
                    writer.writerow([url, vuln_type, status, '', '', ''])
                elif isinstance(finding, dict):
                    status = 'VULNERABLE' if finding.get('vulnerable', False) else 'SAFE'
                    param = finding.get('param', '')
                    payload = finding.get('payload', '')
                    evidence = str(finding.get('evidence', ''))[:100]
                    writer.writerow([url, vuln_type, status, param, payload, evidence])

    return filepath


def save_results_html(results, output_dir='output', filename=None, target_url='', scan_stats=None):
    """
    Save scan results to beautiful HTML report.
    
    Args:
        results: Results dictionary to save
        output_dir: Output directory path
        filename: Custom filename (optional)
        target_url: Target URL that was scanned
        scan_stats: Dictionary with scan statistics
    
    Returns:
        str: Path to saved file
    """
    create_directory(output_dir)

     # defensive: ensure results is dict
    if not isinstance(results, dict):
        results = {}
    
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_report_{timestamp}.html'

    try:
        filename = sanitize_filename(filename)
    except Exception:
        pass
    
    filepath = os.path.join(output_dir, filename)
    
    # Count vulnerabilities
    total_vulns = 0
    critical_vulns = 0
    vuln_breakdown = {}
    
    for url, vulns in results.items():
        for vuln_type, finding in vulns.items():
            if isinstance(finding, bool) and finding:
                total_vulns += 1
                vuln_breakdown[vuln_type] = vuln_breakdown.get(vuln_type, 0) + 1
            elif isinstance(finding, dict) and finding.get('vulnerable'):
                total_vulns += 1
                vuln_breakdown[vuln_type] = vuln_breakdown.get(vuln_type, 0) + 1
                # Critical vulnerabilities
                if vuln_type in ['sql_injection', 'rce', 'lfi']:
                    critical_vulns += 1
    
    # Scan statistics
    urls_scanned = len(results)
    scan_time = scan_stats.get('duration', 0) if scan_stats else 0
    
    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Frieza Security Scan Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            min-height: 100vh;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        
        .header {{
            background: white;
            padding: 40px;
            border-radius: 15px;
            margin-bottom: 30px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
        }}
        
        .header h1 {{
            font-size: 42px;
            color: #667eea;
            margin-bottom: 10px;
        }}
        
        .header .timestamp {{
            color: #666;
            font-size: 14px;
            margin-bottom: 20px;
        }}
        
        .header .target {{
            background: #f5f5f5;
            padding: 15px;
            border-radius: 8px;
            font-family: monospace;
            word-break: break-all;
        }}
        
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .stat-card {{
            background: white;
            padding: 25px;
            border-radius: 15px;
            box-shadow: 0 5px 20px rgba(0,0,0,0.1);
            text-align: center;
        }}
        
        .stat-number {{
            font-size: 48px;
            font-weight: bold;
            margin-bottom: 10px;
        }}
        
        .stat-number.green {{ color: #4caf50; }}
        .stat-number.red {{ color: #f44336; }}
        .stat-number.orange {{ color: #ff9800; }}
        .stat-number.blue {{ color: #2196f3; }}
        
        .stat-label {{
            font-size: 14px;
            color: #666;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        
        .vulnerability-summary {{
            background: white;
            padding: 30px;
            border-radius: 15px;
            margin-bottom: 30px;
            box-shadow: 0 5px 20px rgba(0,0,0,0.1);
        }}
        
        .vulnerability-summary h2 {{
            color: #333;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 3px solid #667eea;
        }}
        
        .vuln-breakdown {{
            display: grid;
            gap: 10px;
        }}
        
        .vuln-item {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px;
            background: #f9f9f9;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }}
        
        .vuln-item .name {{
            font-weight: 500;
            text-transform: uppercase;
            font-size: 13px;
        }}
        
        .vuln-item .count {{
            background: #667eea;
            color: white;
            padding: 4px 12px;
            border-radius: 20px;
            font-weight: bold;
        }}
        
        .url-section {{
            background: white;
            padding: 30px;
            margin: 20px 0;
            border-radius: 15px;
            box-shadow: 0 5px 20px rgba(0,0,0,0.1);
        }}
        
        .url-section h3 {{
            color: #333;
            margin-bottom: 20px;
            word-break: break-all;
            font-size: 18px;
        }}
        
        .finding {{
            padding: 20px;
            margin: 15px 0;
            border-radius: 10px;
            border-left: 5px solid;
        }}
        
        .finding.vulnerable {{
            background: #ffebee;
            border-left-color: #f44336;
        }}
        
        .finding.safe {{
            background: #e8f5e9;
            border-left-color: #4caf50;
        }}
        
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        
        .finding-title {{
            font-weight: bold;
            font-size: 16px;
            text-transform: uppercase;
        }}
        
        .finding-status {{
            padding: 6px 16px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 12px;
        }}
        
        .finding-status.vulnerable {{
            background: #f44336;
            color: white;
        }}
        
        .finding-status.safe {{
            background: #4caf50;
            color: white;
        }}
        
        .finding-details {{
            margin-top: 10px;
            padding-top: 10px;
            border-top: 1px solid rgba(0,0,0,0.1);
        }}
        
        .finding-detail {{
            margin: 8px 0;
            font-size: 14px;
        }}
        
        .finding-detail strong {{
            color: #333;
            margin-right: 8px;
        }}
        
        .finding-detail code {{
            background: #f5f5f5;
            padding: 2px 8px;
            border-radius: 4px;
            font-family: monospace;
            color: #d63384;
        }}
        
        .footer {{
            text-align: center;
            color: white;
            margin-top: 40px;
            padding: 20px;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
            margin-left: 10px;
        }}
        
        .severity-critical {{
            background: #d32f2f;
            color: white;
        }}
        
        .severity-high {{
            background: #f57c00;
            color: white;
        }}
        
        .severity-medium {{
            background: #fbc02d;
            color: #333;
        }}
        
        .severity-low {{
            background: #689f38;
            color: white;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Frieza Security Report</h1>
            <div class="timestamp">Generated: {datetime.now().strftime('%B %d, %Y at %H:%M:%S')}</div>
            <div class="target"><strong>Target:</strong> {target_url}</div>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-number blue">{urls_scanned}</div>
                <div class="stat-label">URLs Scanned</div>
            </div>
            <div class="stat-card">
                <div class="stat-number red">{total_vulns}</div>
                <div class="stat-label">Vulnerabilities</div>
            </div>
            <div class="stat-card">
                <div class="stat-number orange">{critical_vulns}</div>
                <div class="stat-label">Critical Issues</div>
            </div>
            <div class="stat-card">
                <div class="stat-number green">{scan_time:.1f}s</div>
                <div class="stat-label">Scan Duration</div>
            </div>
        </div>
"""
    
    # Vulnerability breakdown
    if vuln_breakdown:
        html_content += """
        <div class="vulnerability-summary">
            <h2>Vulnerability Breakdown</h2>
            <div class="vuln-breakdown">
"""
        for vuln_type, count in sorted(vuln_breakdown.items(), key=lambda x: x[1], reverse=True):
            vuln_name = vuln_type.replace('_', ' ').title()
            html_content += f"""
                <div class="vuln-item">
                    <span class="name">{vuln_name}</span>
                    <span class="count">{count}</span>
                </div>
"""
        html_content += """
            </div>
        </div>
"""
    
    # Detailed findings per URL
    for url, vulns in results.items():
        html_content += f"""
        <div class="url-section">
            <h3>📍 {url}</h3>
"""
        
        for vuln_type, finding in vulns.items():
            is_vulnerable = False
            details = {}
            
            if isinstance(finding, bool):
                is_vulnerable = finding
            elif isinstance(finding, dict):
                is_vulnerable = finding.get('vulnerable', False)
                details = finding
            
            vuln_name = vuln_type.replace('_', ' ').title()
            status_class = 'vulnerable' if is_vulnerable else 'safe'
            status_text = '⚠️ VULNERABLE' if is_vulnerable else '✓ SAFE'
            
            # Determine severity
            severity = ''
            if is_vulnerable:
                if vuln_type in ['sql_injection', 'rce']:
                    severity = '<span class="severity-badge severity-critical">Critical</span>'
                elif vuln_type in ['xss', 'lfi', 'rfi']:
                    severity = '<span class="severity-badge severity-high">High</span>'
                elif vuln_type in ['csrf', 'path_traversal']:
                    severity = '<span class="severity-badge severity-medium">Medium</span>'
                else:
                    severity = '<span class="severity-badge severity-low">Low</span>'
            
            html_content += f"""
            <div class="finding {status_class}">
                <div class="finding-header">
                    <span class="finding-title">{vuln_name}{severity}</span>
                    <span class="finding-status {status_class}">{status_text}</span>
                </div>
"""
            
            if details and is_vulnerable:
                html_content += '<div class="finding-details">'
                
                if 'param' in details and details['param']:
                    html_content += f'<div class="finding-detail"><strong>Parameter:</strong> <code>{details["param"]}</code></div>'
                
                if 'payload' in details and details['payload']:
                    payload_escaped = str(details['payload']).replace('<', '&lt;').replace('>', '&gt;')
                    html_content += f'<div class="finding-detail"><strong>Payload:</strong> <code>{payload_escaped}</code></div>'
                
                if 'evidence' in details and details['evidence']:
                    evidence_escaped = str(details['evidence'])[:200].replace('<', '&lt;').replace('>', '&gt;')
                    html_content += f'<div class="finding-detail"><strong>Evidence:</strong> {evidence_escaped}</div>'
                
                if 'type' in details and details['type']:
                    html_content += f'<div class="finding-detail"><strong>Type:</strong> {details["type"]}</div>'
                
                html_content += '</div>'
            
            html_content += '</div>'
        
        html_content += '</div>'
    
    html_content += """
        <div class="footer">
            <p>Generated by Frieza Security Framework v1.0</p>
            <p>For authorized security testing only</p>
        </div>
    </div>
</body>
</html>
"""
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return filepath


def format_time(seconds):
    """Format seconds into readable time string."""
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.2f} minutes"
    else:
        hours = seconds / 3600
        return f"{hours:.2f} hours"


def validate_url(url):
    """Validate URL format."""
    from urllib.parse import urlparse
    
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False


def sanitize_filename(filename):
    """Sanitize filename to remove invalid characters."""
    import re
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    if len(filename) > 200:
        filename = filename[:200]
        
    return filename


def print_colored(text, color='white'):
    """
    Print colored text to console.
    
    Args:
        text: Text to print
        color: Color name (red, green, yellow, blue, magenta, cyan, white)
    """
    from config.config import Config
    colors = Config.COLORS
    
    if color in colors:
        print(f"{colors[color]}{text}{colors['reset']}")
    else:
        print(text)