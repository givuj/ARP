from scapy.all import sniff, IP, ICMP, Ether, sendp, send
import sys

# 核心配置
TARGET_IP = "192.168.1.28"  # 你的手机IP
IFACE = "WLAN"              # 你的无线网卡名
GATEWAY_IP = "192.168.1.1"  # 路由器/网关IP（根据你的网络修改）

def send_icmp_error(packet, error_type=3, error_code=1):
    """
    发送伪造的ICMP错误数据包
    :param packet: 原始数据包
    :param error_type: ICMP错误类型（3=目标不可达）
    :param error_code: ICMP错误码（1=主机不可达，3=端口不可达）
    """
    try:
        # 构造ICMP错误包的核心部分：IP层 + ICMP层
        # 反转源/目的IP，让错误包发回给请求方
        ip_layer = IP(
            src=packet[IP].dst,  # 错误包的源IP = 原始包的目的IP
            dst=packet[IP].src,  # 错误包的目的IP = 原始包的源IP
            ttl=64
        )
        
        # 构造ICMP错误包（包含原始数据包的前8字节，符合RFC标准）
        icmp_layer = ICMP(
            type=error_type,
            code=error_code,
            id=packet[IP].id if hasattr(packet[IP], 'id') else 1,
            seq=packet[IP].seq if hasattr(packet[IP], 'seq') else 1
        ) / packet[IP].payload[:8]  # 包含原始包前8字节（RFC要求）

        # 如果有以太网层，需要构造Ether层保证正确发送
        if Ether in packet:
            ether_layer = Ether(
                src=packet[Ether].dst,
                dst=packet[Ether].src
            )
            error_packet = ether_layer / ip_layer / icmp_layer
            sendp(error_packet, iface=IFACE, verbose=0)
        else:
            error_packet = ip_layer / icmp_layer
            send(error_packet, iface=IFACE, verbose=0)
            
        return True
    except Exception as e:
        print(f"⚠️  发送错误包失败: {e}", file=sys.stderr)
        return False

def handle_target_packets(packet):
    """处理目标手机的IP数据包，发送ICMP错误包而非丢弃"""
    if IP in packet and packet[IP].src != "0.0.0.0":  # 排除DHCP等特殊包
        # 1. 处理手机出站包（手机→外网）：返回「主机不可达」错误
        if packet[IP].src == TARGET_IP:
            print(f"🚫 拦截手机出站包：{packet[IP].src} → {packet[IP].dst}，发送ICMP主机不可达")
            send_icmp_error(packet, error_type=3, error_code=1)
        
        # 2. 处理手机入站包（外网→手机）：返回「端口不可达」错误
        elif packet[IP].dst == TARGET_IP:
            print(f"🚫 拦截手机入站包：{packet[IP].src} → {packet[IP].dst}，发送ICMP端口不可达")
            send_icmp_error(packet, error_type=3, error_code=3)

if __name__ == "__main__":
    print(f"🔴 开始阻断手机 {TARGET_IP} 所有IPv4网络流量（伪造ICMP错误包）！")
    print(f"💡 网关IP: {GATEWAY_IP} | 网卡: {IFACE}")
    print(f"💡 按Ctrl+C停止阻断\n")
    
    try:
        # 监听所有IP流量，处理目标包
        sniff(iface=IFACE, filter="ip", prn=handle_target_packets, store=0)
    except KeyboardInterrupt:
        print("\n✅ 已停止阻断，恢复正常网络")
    except PermissionError:
        print("❌ 权限不足！请以管理员身份运行此脚本（右键→以管理员身份运行）", file=sys.stderr)
    except Exception as e:
        print(f"❌ 运行出错: {e}", file=sys.stderr)