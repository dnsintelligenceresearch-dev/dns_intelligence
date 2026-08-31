import dns.resolver

resolver = dns.resolver.Resolver()

resolver.nameservers = [
    "1.1.1.1",
    "8.8.8.8"
]

resolver.timeout = 3
resolver.lifetime = 6

print("DNS servers being used:")
print(resolver.nameservers)

print("\nTesting TXT...")
try:
    answers = resolver.resolve("google.com", "TXT")

    for answer in answers:
        print(answer)

except Exception as e:
    print("TXT ERROR:", e)

print("\nTesting NS...")
try:
    answers = resolver.resolve("google.com", "NS")

    for answer in answers:
        print(answer)

except Exception as e:
    print("NS ERROR:", e)