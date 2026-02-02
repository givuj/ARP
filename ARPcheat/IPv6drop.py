from scapy.all import sniff, IPv6, Ether

# 核心配置
TARGET_IPV6 = "fe80::e2bf:3cff:fe08:5d51"  # 目标IPv6
IFACE = "Wi-Fi"                            # 网卡名

def drop_target_ipv6_packets(packet):
    """丢弃目标设备的所有IPv6数据包"""
    if IPv6 in packet:
        # 丢弃目标出站IPv6包
        if packet[IPv6].src == TARGET_IPV6:
            print(f"🚫 丢弃IPv6出站包：{packet[IPv6].src} → {packet[IPv6].dst}")
            return
        # 丢弃目标入站IPv6包
        if packet[IPv6].dst == TARGET_IPV6:
            print(f"🚫 丢弃IPv6入站包：{packet[IPv6].src} → {packet[IPv6].dst}")
            return

if __name__ == "__main__":
    print(f"🔴 开始阻断IPv6设备 {TARGET_IPV6} 所有流量！")
    print(f"💡 按Ctrl+C停止断网\n")
    # 监听IPv6流量并丢弃目标包
    sniff(iface=IFACE, filter="ip6", prn=drop_target_ipv6_packets, store=0)