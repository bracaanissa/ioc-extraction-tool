# IOC Extraction Tool

## Overview
This Python tool extracts Indicators of Compromise (IOCs) from text, logs, or reports and checks their reputation using the VirusTotal API. It is designed to help security analysts or SOC interns quickly identify suspicious IPs, domains, URLs, and file hashes and generate structured reports.

## Features
- Extracts **IP addresses, domains, URLs, and file hashes** (MD5, SHA1, SHA256) from any text input
- Integrates with **VirusTotal API** to check if an IOC is malicious, clean, or unknown
- Generates a **CSV report** with aligned columns for easy analysis
- Beginner-friendly, modular Python code, ready for further enhancements

## Technologies
- Python 3
- Pandas
- Requests
- Regex (Regular Expressions)

## Installation
1. Clone this repository:
```bash
git clone https://github.com/bracaanissa/ioc-extractor-tool.git
```

2. Install dependencies
```bash
pip install pandas requests
```

## Usage
1. Obtain a VirusTotal API key by signing up at VirusTotal
2. Open test_ioc.py and replace the placeholder with your API key:
```python
API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
```
3. Add your sample text or log content in test_ioc.py under sample_text.
4. Run the script:
```bash
python test_ioc.py
```
5. Check the generated ioc_report.csv for IOCs and their reputations.

## Next Steps/ Future Enhancements
- Add risk levels (High / Medium / Low) based on VirusTotal reputation
- Support batch processing for multiple files or logs
- Integrate with a dashboard for real-time visualization
- Combine with the Phishing Email Analyzer to create a full Security Automation Toolkit

## Notes
- Do not commit your real API key to GitHub. Use the placeholder ```"YOUR_VIRUSTOTAL_API_KEY"``` for the public repo.
- This project is SOC-relevant and demonstrates practical skills in Python automation, threat intelligence, and security operations.