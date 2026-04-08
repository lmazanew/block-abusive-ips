block-abusive-ips.sh is a lightweight Linux bash script that protects a web server by automatically blocking malicious IP addresses using the system firewall (iptables).

It works in two ways: you can either block an entire list of known bad IPs all at once, or run it in live monitor mode where it watches your web server's access log in real time and instantly blocks any listed IP the moment it makes a request — before it can do further damage.

All blocked IPs are isolated in a dedicated firewall chain, making it easy to audit or completely reverse with a single command, without touching any of your existing firewall rules. Every action is timestamped and written to a log file for full auditability.
