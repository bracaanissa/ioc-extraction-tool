import re
import pandas as pd
import requests

# ===============================
# VirusTotal Reputation Checker
# ===============================
def check_virustotal(ioc, api_key, ioc_type="url"):
    """
    Checks the reputation of an IOC (Indicator of Compromise) on VirusTotal.

    Parameters:
        ioc (str): The IOC to check (IP, domain, URL, or file hash)
        api_key (str): Your VirusTotal API key
        ioc_type (str): Type of IOC: 'url', 'ip', 'domain', 'file'

    Returns:
        str: 'Malicious', 'Clean', or 'Unknown' based on VirusTotal results
    """

    headers = {"x-apikey": api_key}

    # Map IOC type to the correct VirusTotal API endpoint
    if ioc_type == "url":
        # Convert URL to a VirusTotal-safe ID using base64 encoding
        import base64
        url_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif ioc_type == "file":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    else:
        return "Unknown"

    # Send API request and handle response
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Check if the IOC is flagged as malicious by any engine
            malicious_count = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0)
            if malicious_count > 0:
                return "Malicious"
            else:
                return "Clean"
        else:
            # API returned an error (e.g., rate limit exceeded or invalid IOC)
            return "Unknown"
    except Exception as e:
        # Catch any network or JSON parsing errors
        return "Unknown"


# ===============================
# IOC Extraction Functions
# ===============================

def extract_ips(text):
    """Extracts IPv4 addresses from the input text."""
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    return re.findall(ip_pattern, text)

def extract_domains(text):
    """Extracts domain names from the input text."""
    domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
    return re.findall(domain_pattern, text)

def extract_urls(text):
    """Extracts URLs starting with http or https from the input text."""
    url_pattern = r'https?://[^\s]+'
    return re.findall(url_pattern, text)

def extract_hashes(text):
    """Extracts MD5, SHA1, and SHA256 hashes from the input text."""
    md5_pattern = r'\b[a-fA-F0-9]{32}\b'
    sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
    sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
    hashes = re.findall(md5_pattern, text) + re.findall(sha1_pattern, text) + re.findall(sha256_pattern, text)
    return hashes


# ===============================
# Combine IOC Extraction + Reputation
# ===============================
def extract_iocs_with_reputation(text, api_key=None):
    """
    Extracts IOCs from text and optionally checks their reputation on VirusTotal.

    Returns a dictionary with IOCs and reputations.
    """
    iocs = {
        "IPs": extract_ips(text),
        "Domains": extract_domains(text),
        "URLs": extract_urls(text),
        "Hashes": extract_hashes(text)
    }

    if api_key:
        # Add VirusTotal reputation for each IOC
        iocs_reputation = {}
        for category, items in iocs.items():
            reputations = []
            for item in items:
                ioc_type = category[:-1].lower()  # 'IPs' -> 'ip', 'Domains' -> 'domain'
                rep = check_virustotal(item, api_key, ioc_type=ioc_type)
                reputations.append(rep)
            iocs_reputation[category + "_Reputation"] = reputations
        iocs.update(iocs_reputation)

    return iocs


# ===============================
# Export to CSV
# ===============================
def save_report(iocs, filename="ioc_report.csv"):
    """
    Saves the IOC data to a CSV file.
    Aligns lists of different lengths by filling empty cells with blanks.
    """
    # Find the maximum length of IOC lists
    max_len = max(len(v) for v in iocs.values())
    for key, val in iocs.items():
        if len(val) < max_len:
            iocs[key] = val + [""] * (max_len - len(val))  # fill missing values

    df = pd.DataFrame(iocs)
    df.to_csv(filename, index = False)
