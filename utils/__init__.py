from .helpers import run_system_command, fetch_url, read_file_contents
from .validators import validate_host, validate_url, sanitize_input
import urllib.parse
import requests
import os

# SECURITY FIX: Allowed domains for redirects
ALLOWED_REDIRECT_DOMAINS = {
    "example.com",
    "www.example.com",
    "localhost",
    "127.0.0.1"
}

# SECURITY FIX: Allowed schemes for URLs
ALLOWED_SCHEMES = {"http", "https"}

def validate_redirect_url(url):
    """Validate redirect URL against allowlist.
    
    Returns:
        bool: True if URL is safe for redirect, False otherwise
    """
    if not url:
        return False
    
    try:
        parsed = urllib.parse.urlparse(url)
        
        # Check scheme
        if parsed.scheme not in ALLOWED_SCHEMES:
            return False
        
        # Check domain against allowlist
        hostname = parsed.hostname
        if not hostname:
            return False
        
        # Allow exact matches or subdomains of allowed domains
        for allowed_domain in ALLOWED_REDIRECT_DOMAINS:
            if hostname == allowed_domain or hostname.endswith(f".{allowed_domain}"):
                return True
        
        return False
    except Exception:
        return False

def fetch_url_safely(url):
    """Safely fetch URL content with validation.
    
    Args:
        url: URL to fetch
        
    Returns:
        str: Response content
        
    Raises:
        ValueError: If URL is invalid or not allowed
        Exception: If fetch fails
    """
    if not url:
        raise ValueError("URL is required")
    
    try:
        parsed = urllib.parse.urlparse(url)
        
        # Validate scheme
        if parsed.scheme not in ALLOWED_SCHEMES:
            raise ValueError(f"Scheme {parsed.scheme} not allowed")
        
        # Validate hostname
        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Invalid hostname")
        
        # Block private/internal addresses
        if hostname in ["localhost", "127.0.0.1"] or hostname.startswith("192.168.") or hostname.startswith("10.") or hostname.startswith("172."):
            raise ValueError("Access to internal addresses not allowed")
        
        # Fetch with timeout and size limits
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False,
            stream=True
        )
        
        # Check content length
        content_length = response.headers.get("content-length")
        if content_length and int(content_length) > 1024 * 1024:  # 1MB limit
            raise ValueError("Response too large")
        
        # Read content with size limit
        content = ""
        for chunk in response.iter_content(chunk_size=8192, decode_unicode=True):
            content += chunk
            if len(content) > 1024 * 1024:  # 1MB limit
                raise ValueError("Response too large")
        
        return content
        
    except requests.RequestException as e:
        raise Exception(f"Request failed: {str(e)}")
    except Exception as e:
        if isinstance(e, ValueError):
            raise
        raise Exception(f"Fetch failed: {str(e)}")
