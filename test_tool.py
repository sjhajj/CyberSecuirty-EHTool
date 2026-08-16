from tools.kali_tools import nmap_scan

# Test a simple scan
result = nmap_scan("192.168.56.103")
print("Scan result:")
print(result)
