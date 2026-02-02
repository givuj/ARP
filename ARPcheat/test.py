from scapy.all import ARP, Ether, srp

def scan_lan(ip_range, iface):  # 加iface参数
    """
    扫描局域网IP和MAC
    :param ip_range: 网段，比如"192.168.1.0/24"
    :param iface: 网卡名（从ipconfig看是WLAN）
    :return: 字典{IP: MAC}
    """
    # 构造ARP请求包
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")  # 广播MAC
    packet = ether / arp

    # 发送包并接收响应：指定网卡+超时5秒（原2秒太短）
    result = srp(packet, iface=iface, timeout=5, verbose=0)[0]

    # 解析响应，整理IP-MAC映射
    devices = {}
    for sent, received in result:
        devices[received.psrc] = received.hwsrc

    return devices

if __name__ == "__main__":
    # 替换成你的局域网网段（和ipconfig一致，正确）
    ip_range = "192.168.1.0/24"
    # 关键：指定真实上网网卡（从ipconfig看是WLAN，别填虚拟网卡）
    IFACE = "WLAN"
    devices = scan_lan(ip_range, IFACE)
    
    print("局域网设备列表（IP → MAC）：")
    for ip, mac in devices.items():
        print(f"{ip} → {mac}")