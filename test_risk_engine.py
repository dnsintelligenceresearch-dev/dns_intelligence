from service.risk_engine import analyze_email_risk
import pprint


domain = "google.com"

result = analyze_email_risk(domain)

print("\n================================")
print("EMAIL SECURITY RISK")
print("================================")

print("\nDomain:")
print(result["domain"])

print("\nScore:")
print(result["score"], "/ 100")

print("\nRisk Level:")
print(result["risk_level"])

print("\nPosture:")
pprint.pp(result["posture"])

print("\nPenalties:")
pprint.pp(result["penalties"])

print("\nFinding Count:")
print(result["finding_count"])

print("\nSummary:")
print(result["summary"])

print("\nFindings:")
pprint.pp(result["findings"])