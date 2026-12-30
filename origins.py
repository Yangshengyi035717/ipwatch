"""自动处置只接受实际 TCP 对端，或由已知代理确认的客户端。"""
from ipaddress import ip_address, ip_network, IPv4Address

# 本机使用 NAT，云端公网地址不会出现在 ip addr 中。
PUBLIC_IP = '203.0.113.10'
# Cloudflare 官方代理网段：https://www.cloudflare.com/ips/
EDGES = tuple(ip_network(c) for c in '''
103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14
108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13
173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32
'''.split())


def is_proxy(addr):
    ip=ip_address(addr)
    return any(ip in net for net in EDGES)


def verified(client,peer,reported):
    addr=IPv4Address(client)
    if not addr.is_global or addr.is_multicast or client==PUBLIC_IP or is_proxy(addr):
        return False
    if is_proxy(peer):
        return reported==client
    return client==peer
