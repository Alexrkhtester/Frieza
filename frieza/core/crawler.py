# ============================================================================
# FILE: frieza/core/crawler.py - FIXED VERSION (No Errors)
# ============================================================================

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from collections import deque
import time

class Crawler:
    def __init__(self, base_url, max_depth=3, max_urls=100, delay=0.5, respect_robots=False, print_func=None):
        """
        Initialize the crawler with advanced options.
        
        Args:
            base_url: Starting URL to crawl
            max_depth: Maximum crawl depth (default: 3)
            max_urls: Maximum number of URLs to discover (default: 100)
            delay: Delay between requests in seconds (default: 0.5)
            respect_robots: Whether to respect robots.txt restrictions (default: False)
            print_func: Function to use for colored printing
        """
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.delay = delay
        self.respect_robots = respect_robots
        
        # Use colored print function if provided, otherwise regular print
        if print_func:
            self.print_func = print_func
        else:
            self.print_func = lambda text, color='white': print(text)
        
        # Store visited URLs and their depth
        self.visited_urls = set()
        self.url_queue = deque([(base_url, 0)])  # (url, depth)
        
        # Store URLs by type
        self.urls_with_params = []
        self.urls_without_params = []
        self.form_urls = []
        self.disallowed_urls = []  # URLs from robots.txt (high-value targets!)
        
        # Session for connection pooling
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        
        # Disallowed paths from robots.txt
        self.disallowed_paths = []
        self._parse_robots_txt()  # Always read robots.txt for recon
    
    def _parse_robots_txt(self):
        """Parse robots.txt for intelligence gathering."""
        try:
            robots_url = urljoin(self.base_url, '/robots.txt')
            response = self.session.get(robots_url, timeout=5)
            if response.status_code == 200:
                for line in response.text.split('\n'):
                    if line.strip().lower().startswith('disallow:'):
                        path = line.split(':', 1)[1].strip()
                        if path and path != '/':
                            self.disallowed_paths.append(path)
                
                if self.disallowed_paths:
                    self.print_func(f"✓ Found {len(self.disallowed_paths)} disallowed paths in robots.txt", 'green')
                    if not self.respect_robots:
                        self.print_func("  → These paths will still be crawled for security testing", 'cyan')
                    for path in self.disallowed_paths[:5]:
                        self.print_func(f"    - {path}", 'yellow')
                    if len(self.disallowed_paths) > 5:
                        self.print_func(f"    ... and {len(self.disallowed_paths) - 5} more", 'yellow')
                else:
                    self.print_func("No disallowed paths found in robots.txt", 'cyan')
            else:
                self.print_func(f"No robots.txt found (status: {response.status_code})", 'yellow')
        except Exception as e:
            self.print_func(f"Could not read robots.txt: {e}", 'yellow')
    
    def _is_allowed(self, url):
        """Check if URL is allowed and track disallowed ones."""
        parsed = urlparse(url)
        path = parsed.path
        
        is_disallowed = False
        for disallowed in self.disallowed_paths:
            if path.startswith(disallowed):
                is_disallowed = True
                if url not in self.disallowed_urls:
                    self.disallowed_urls.append(url)
                break
        
        # Only enforce if respect_robots is True
        if self.respect_robots and is_disallowed:
            return False
        
        return True
    
    def _is_valid_url(self, url):
        """Check if URL is valid for crawling."""
        try:
            parsed = urlparse(url)
            
            # Check domain
            if parsed.netloc != self.base_domain:
                return False
            
            # Check scheme
            if parsed.scheme not in ['http', 'https']:
                return False
            
            # Remove fragment
            url_without_fragment = url.split('#')[0]
            if url_without_fragment in self.visited_urls:
                return False
            
            # Filter out file extensions
            excluded_extensions = [
                '.pdf', '.jpg', '.jpeg', '.png', '.gif', '.zip', 
                '.tar', '.gz', '.doc', '.docx', '.xls', '.xlsx',
                '.css', '.js', '.svg', '.ico', '.woff', '.ttf',
                '.mp4', '.mp3', '.avi', '.mov', '.wmv'
            ]
            if any(parsed.path.lower().endswith(ext) for ext in excluded_extensions):
                return False
            
            # Filter out logout URLs
            logout_keywords = ['logout', 'signout', 'sign-out', 'sign_out']
            if any(keyword in parsed.path.lower() for keyword in logout_keywords):
                return False
            
            return True
            
        except Exception:
            return False
    
    def _extract_links(self, url, html_content, current_depth):
        """Extract and queue valid links from HTML content."""
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Extract links from <a> tags
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(url, href)
                
                if self._is_valid_url(full_url) and self._is_allowed(full_url):
                    if current_depth < self.max_depth:
                        self.url_queue.append((full_url, current_depth + 1))
                    
                    # Categorize URL
                    parsed = urlparse(full_url)
                    if parsed.query:
                        if full_url not in self.urls_with_params:
                            self.urls_with_params.append(full_url)
                    else:
                        if full_url not in self.urls_without_params:
                            self.urls_without_params.append(full_url)
            
            # Extract forms
            for form in soup.find_all('form'):
                action = form.get('action', '')
                form_url = urljoin(url, action) if action else url
                
                if self._is_valid_url(form_url) and form_url not in self.form_urls:
                    self.form_urls.append(form_url)
                    
        except Exception as e:
            self.print_func(f"Error extracting links from {url}: {e}", 'red')
    
    def _crawl_url(self, url, depth):
        """Crawl a single URL and extract links."""
        try:
            time.sleep(self.delay)
            
            self.print_func(f"  Crawling (depth {depth}): {url}", 'cyan')
            
            response = self.session.get(
                url, 
                timeout=10,
                allow_redirects=True,
                verify=False  # For testing
            )
            
            # Only process HTML content
            content_type = response.headers.get('Content-Type', '')
            if 'text/html' not in content_type.lower():
                return
            
            if response.status_code != 200:
                self.print_func(f"  Non-200 status ({response.status_code}): {url}", 'yellow')
                return
            
            # Extract links
            self._extract_links(url, response.text, depth)
            
        except requests.exceptions.Timeout:
            self.print_func(f"  Timeout: {url}", 'yellow')
        except requests.exceptions.SSLError:
            self.print_func(f"  SSL Error: {url}", 'yellow')
        except requests.exceptions.ConnectionError:
            self.print_func(f"  Connection error: {url}", 'red')
        except requests.exceptions.RequestException as e:
            self.print_func(f"  Error: {url} - {e}", 'red')
        except Exception as e:
            self.print_func(f"  Unexpected error: {url} - {e}", 'red')
    
    def start(self):
        """Start the crawling process."""
        self.print_func(f"\n{'='*70}", 'cyan')
        self.print_func(f"Starting crawl of {self.base_url}", 'green')
        self.print_func(f"Max depth: {self.max_depth} | Max URLs: {self.max_urls}", 'cyan')
        self.print_func(f"{'='*70}\n", 'cyan')
        
        while self.url_queue and len(self.visited_urls) < self.max_urls:
            url, depth = self.url_queue.popleft()
            
            url_without_fragment = url.split('#')[0]
            if url_without_fragment in self.visited_urls:
                continue
            
            self.visited_urls.add(url_without_fragment)
            self._crawl_url(url_without_fragment, depth)
        
        # Compile results
        all_urls = list(self.visited_urls)
        
        self.print_func(f"\n{'='*70}", 'green')
        self.print_func(f"✓ Crawl complete! Found {len(all_urls)} URLs", 'green')
        self.print_func(f"  • URLs with parameters: {len(self.urls_with_params)}", 'cyan')
        self.print_func(f"  • URLs without parameters: {len(self.urls_without_params)}", 'cyan')
        self.print_func(f"  • Forms found: {len(self.form_urls)}", 'cyan')
        
        if self.disallowed_urls:
            self.print_func(f"  • URLs from robots.txt: {len(self.disallowed_urls)} ⚠️ (High-value targets!)", 'yellow')
        
        self.print_func(f"{'='*70}\n", 'green')
        
        return {
            'all': all_urls,
            'with_params': self.urls_with_params,
            'without_params': self.urls_without_params,
            'forms': self.form_urls,
            'robots_disallowed': self.disallowed_urls
        }
    
    def get_interesting_urls(self):
        """Get prioritized URLs for testing."""
        interesting = self.disallowed_urls.copy()
        interesting.extend([url for url in self.urls_with_params if url not in interesting])
        interesting.extend([url for url in self.form_urls if url not in interesting])
        return interesting
    
    def close(self):
        """Close the session."""
        self.session.close()