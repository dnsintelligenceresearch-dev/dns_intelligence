from service.dns_service import (
    lookup_a,
    lookup_mx,
    lookup_txt,
    lookup_spf,
    lookup_all
)


domain = "google.com"

print("\nA RECORD")
print(lookup_a(domain))

print("\nMX RECORD")
print(lookup_mx(domain))

print("\nTXT RECORD")
print(lookup_txt(domain))

print("\nSPF RECORD")
print(lookup_spf(domain))

print("\nALL")
print(lookup_all(domain))