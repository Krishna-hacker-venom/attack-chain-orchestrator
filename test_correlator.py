from app.services.finding_correlator import correlate_and_filter

sample = [
    {"name": "CSP Header Not Set", "url": "http://localhost:3000", "risk": "Medium", "param": None},
    {"name": "CSP Header Not Set", "url": "http://localhost:3000/sitemap.xml", "risk": "Medium", "param": None},
    {"name": "Cross-Domain Misconfiguration", "url": "http://localhost:3000/robots.txt", "risk": "Medium", "param": None},
]

result = correlate_and_filter(sample)
print("to_save:", len(result["to_save"]))
print("to_chain_plan:", len(result["to_chain_plan"]))
