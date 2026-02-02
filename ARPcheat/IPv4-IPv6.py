from scapy.all import (
    ARP, Ether, ICMPv6ND_NS, ICMPv6ND_NA,
    ICMPv6NDOptSrcLLAddr, ICMPv6NDOptDstLLAddr,
    IPv6, sendp, sniff, srp, get_if_hwaddr  # 新增get_if_hwaddr
)
import sys

def get_mac_by_ipv4(target_ipv4, iface):
    arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ipv4)
    answered, unanswered = srp(arp_request, iface=iface, timeout=10, verbose=1)  
    print(f"发送ARP请求数：{len(unanswered)}，收到响应数：{len(answered)}")
    if answered:
        return answered[0][1][ARP].hwsrc
    return None

def get_ipv6_by_mac(target_mac, iface, target_ipv6="::"):
    # 新增：获取本机WLAN的MAC
    local_mac = get_if_hwaddr(iface)
    mac_parts = target_mac.split(":")
    ns_dst_mac = f"33:33:ff:{mac_parts[3]}:{mac_parts[4]}:{mac_parts[5]}"

    if target_ipv6 == "::":
        ns_dst_ipv6 = "ff02::1"
        ns_tgt = "::"
    else:
        last_24 = target_ipv6.split(":")[-3:]
        ns_dst_ipv6 = f"ff02::1:ff{last_24[1]}{last_24[2]}"
        ns_tgt = target_ipv6

    # 修正：SrcLLAddr填本机MAC
    ns_packet = Ether(dst=ns_dst_mac) / \
                IPv6(dst=ns_dst_ipv6, src="::") / \
                ICMPv6ND_NS(tgt=ns_tgt) / \
                ICMPv6NDOptSrcLLAddr(lladdr=local_mac)  # ✅ 本机MAC

    matched_ipv6 = None

    def ndp_callback(pkt):
        nonlocal matched_ipv6
        if (pkt.haslayer(ICMPv6ND_NA) and 
            pkt.haslayer(ICMPv6NDOptDstLLAddr) and
            pkt[ICMPv6NDOptDstLLAddr].lladdr == target_mac):
            matched_ipv6 = pkt[IPv6].src
            print(f"✅ 捕获到NA包，IPv6: {matched_ipv6}")

    sniff(
        iface=iface,
        filter="ip6 and icmp6",
        prn=ndp_callback,
        timeout=15,
        store=0,
        promisc=True,
        started_callback=lambda: sendp(ns_packet, iface=iface, verbose=1)
    )

    return matched_ipv6

if __name__ == "__main__":
    TARGET_IPV4 = "192.168.1.28"
    IFACE = "WLAN"
    
    phone_mac = get_mac_by_ipv4(TARGET_IPV4, IFACE)
    if not phone_mac:
        print("❌ 未找到IPv4对应的MAC")
        sys.exit(1)
    print(f"✅ 目标MAC: {phone_mac}")
    
    phone_ipv6 = get_ipv6_by_mac(phone_mac, IFACE)
    
    if phone_ipv6:
        print(f"✅ 找到IPv6: {phone_ipv6}%{IFACE}")
    else:
        print("❌ 未找到IPv6（请确认手机开启IPv6+网络支持IPv6）")