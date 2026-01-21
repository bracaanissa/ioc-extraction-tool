from ioc_extractor import extract_iocs_with_reputation, save_report

API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

sample_text = """
Suspicious IP: 192.168.1.100
Malicious domain: badsite.com
Suspicious URL: http://phishingsite.com/login
Malware hash: d41d8cd98f00b204e9800998ecf8427e
"""

iocs = extract_iocs_with_reputation(sample_text, api_key=API_KEY)
print(iocs)
save_report(iocs)
