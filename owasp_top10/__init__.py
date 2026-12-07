"""Vulnerable and fixed examples for each category of the OWASP Top 10 (2025).

Every module puts a ``vulnerable_*`` function next to its ``fixed_*`` counterpart.
The vulnerable code is deliberately insecure and exists only to be read and tested.
"""

CATEGORIES: dict[str, tuple[str, str]] = {
    "a01": ("A01:2025 Broken Access Control", "owasp_top10.a01_broken_access_control"),
    "a02": ("A02:2025 Security Misconfiguration", "owasp_top10.a02_security_misconfiguration"),
    "a03": ("A03:2025 Software Supply Chain Failures", "owasp_top10.a03_supply_chain"),
    "a04": ("A04:2025 Cryptographic Failures", "owasp_top10.a04_cryptographic_failures"),
    "a05": ("A05:2025 Injection", "owasp_top10.a05_injection"),
    "a06": ("A06:2025 Insecure Design", "owasp_top10.a06_insecure_design"),
    "a07": ("A07:2025 Authentication Failures", "owasp_top10.a07_authentication_failures"),
    "a08": ("A08:2025 Software or Data Integrity Failures", "owasp_top10.a08_integrity_failures"),
    "a09": ("A09:2025 Security Logging and Alerting Failures", "owasp_top10.a09_logging_failures"),
    "a10": ("A10:2025 Mishandling of Exceptional Conditions", "owasp_top10.a10_exceptional_conditions"),
}
