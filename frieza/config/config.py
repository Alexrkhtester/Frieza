# ============================================================================
# FILE 2: frieza/config/config.py
# ============================================================================
class Config:
    """Configuration settings for Frieza framework."""

    BASE_URL = "http://example.com"
    OUTPUT_DIR = "output"
    
    # Crawler settings
    MAX_DEPTH = 3
    MAX_URLS = 100
    CRAWL_DELAY = 0.5
    RESPECT_ROBOTS = False
    
    # Scanner settings
    SCAN_TIMEOUT = 10
    SCAN_DELAY = 0.3

    # General networking options
    VERIFY_SSL = False  # Added for unified SSL handling

    
    # Colored output
    COLORS = {
        'red': '\033[91m',
        'green': '\033[92m',
        'yellow': '\033[93m',
        'blue': '\033[94m',
        'magenta': '\033[95m',
        'cyan': '\033[96m',
        'white': '\033[97m',
        'reset': '\033[0m',
        'bold': '\033[1m'
    }