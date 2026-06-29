import socket
import sys
from datetime import datetime

# A dictionary mapping common ports to their typical services
COMMON_PORTS = {
    21: "FTP (File Transfer)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Remote Access - WEAK)",
    25: "SMTP (Email)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Web Server)",
    110: "POP3 (Email)",
    443: "HTTPS (Secure Web Server)",
    3389: "RDP (Remote Desktop)"
}

def grab_banner(s):
    """Attempts to receive a banner/version string from the open socket."""
    try:
        # Set a short timeout so the script doesn't hang waiting for a banner
        s.settimeout(2.0)
        # Send a generic HTTP request to trigger a response if it's a web server
        s.send(b"GET / HTTP/1.1\r\n\r\n")
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        return banner
    except Exception:
        return "No banner detected (Service running but silent)"

def scan_target(target_host, ports):
    """Scans the specified ports on the target host."""
    print("-" * 50)
    print(f"Scanning Target: {target_host}")
    print(f"Time Started: {str(datetime.now())}")
    print("-" * 50)

    scan_results = []

    try:
        # Resolve hostname to IP address if a domain name is given
        target_ip = socket.gethostbyname(target_host)
    except socket.gaierror:
        print("\n[!] Hostname could not be resolved.")
        sys.exit()

    for port in ports:
        # Create a socket object (AF_INET = IPv4, SOCK_STREAM = TCP)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Set a timeout for the connection attempt (in seconds)
        s.settimeout(1.0)
        
        # Connect to the target IP and port
        result = s.connect_ex((target_ip, port))
        
        # connect_ex returns 0 if the connection was successful
        if result == 0:
            service_name = COMMON_PORTS.get(port, "Unknown Service")
            print(f"[+] Port {port} is OPEN ({service_name})")
            
            # Attempt to grab the software version banner
            banner = grab_banner(s)
            clean_banner = banner.splitlines()[0] if banner.splitlines() else "No banner"
            print(f"    |_ Banner: {clean_banner}")
            
            # Basic vulnerability/weak configuration logic
            vulnerability_notes = "None identified based on port alone."
            if port in [21, 23]:
                vulnerability_notes = "CRITICAL: Protocol transmits data in cleartext. Upgrade to SFTP/SSH."
            elif port == 80:
                vulnerability_notes = "LOW: HTTP unencrypted. Ensure sensitive data is handled over HTTPS (443)."

            scan_results.append({
                "port": port,
                "service": service_name,
                "banner": clean_banner,
                "risk": vulnerability_notes
            })
        
        # Close the socket connection
        s.close()
        
    return scan_results

def generate_report(target, results, filename="vulnerability_report.txt"):
    """Generates a structured text report of the scan results."""
    with open(filename, "w") as report:
        report.write("=" * 60 + "\n")
        report.write(f"VULNERABILITY ASSESSMENT REPORT\n")
        report.write(f"Target Host: {target}\n")
        report.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        report.write("=" * 60 + "\n\n")
        
        if not results:
            report.write("No open ports or obvious vulnerabilities were detected during this scan.\n")
        else:
            for item in results:
                report.write(f"[*] PORT {item['port']} - {item['service']}\n")
                report.write(f"    Service Banner: {item['banner']}\n")
                report.write(f"    Security Note:  {item['risk']}\n")
                report.write("-" * 40 + "\n")
            
    print(f"\n[+] Report successfully saved to '{filename}'")

if __name__ == "__main__":
    # Define a safe local target for testing (localhost)
    TARGET = "127.0.0.1" 
    
    # Define a list of ports you want to check
    PORTS_TO_SCAN = [21, 22, 23, 25, 53, 80, 443, 3389]
    
    # Run the scanner
    results = scan_target(TARGET, PORTS_TO_SCAN)
    
    # Compile the final report
    generate_report(TARGET, results)
