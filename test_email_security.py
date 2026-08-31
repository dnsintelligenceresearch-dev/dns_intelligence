from service.email_security import analyze_email_security
import pprint


domain = "google.com"

result = analyze_email_security(domain)

print("\n================================")
print("EMAIL SECURITY POSTURE")
print("================================")

print("\nDomain:")
print(result["domain"])

print("\nSecurity Posture:")
pprint.pp(result["posture"])

print("\nFindings:")
pprint.pp(result["findings"])

print("\nFinding Count:")
print(result["finding_count"])