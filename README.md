\# Phishing Investigation Toolkit



A lightweight Python and Streamlit-based tool for investigating suspicious email files (.eml).



\## Features



\- Parses email headers and message body.

\- Compares From, Reply-To, and Return-Path addresses.

\- Extracts URLs, domains, and IPv4 addresses.

\- Extracts attachment metadata and SHA-256 hashes.

\- Parses available SPF, DKIM, and DMARC results from Authentication-Results headers.

\- Provides heuristic risk scoring and investigation findings.

\- Exports investigation reports in JSON and TXT formats.



\## Technologies



\- Python

\- Streamlit

\- Email parsing

\- Regular expressions

\- SHA-256 hashing



\## Installation



```bash

pip install -r requirements.txt

streamlit run app.py

