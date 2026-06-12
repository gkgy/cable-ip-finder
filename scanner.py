"""
CableLink IP Finder - ARP 扫描器核心模块

对新连接所在的子网进行 ARP 扫描，快速发现同网段的所有设备 IP。
"""

import ipaddress
import logging
import platform
import threading
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set

from scapy.all import ARP, Ether, conf, srp

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """ARP 扫描结果"""
    ip: str
    mac: str
    interface: str
    is_new: bool = False  # 是否为新发现（相比上次扫描）


class ARPScanner:
    """
    ARP 扫描器

    对指定网卡的子网进行 ARP 扫描，发现同网段的所有设备。
    支持 169.254.x.x link-local 地址的优化扫描。
    """

    # 扫描参数
    ARP_TIMEOUT = 2.0  # 单次 ARP 请求超时（秒）
    ARP_RETRY = 1  # 重试次数
    BATCH_SIZE = 64  # 并发扫描批次大小
    LINK_LOCAL_PREFIX = "169.254."

    def __init__(
        self,
        on_scan_start: Optional[Callable[[str], None]] = None,
        on_scan_progress: Optional[Callable[[str, int, int], None]] = None,
        on_scan_complete: Optional[Callable[[str, List[ScanResult]], None]] = None,
        on_device_found: Optional[Callable[[ScanResult], None]] = None,
    ) -> None:
        """
        初始化 ARP 扫描器

        Args:
            on_scan_start: 扫描开始回调，参数为接口名
            on_scan_progress: 扫描进度回调，参数为(接口名, 已扫描数, 总数)
            on_scan_complete: 扫描完成回调，参数为(接口名, 结果列表)
            on_device_found: 发现设备回调，参数为扫描结果
        """
        self._on_scan_start = on_scan_start
        self._on_scan_progress = on_scan_progress
        self._on_scan_complete = on_scan_complete
        self._on_device_found = on_device_found
        self._known_devices: Dict[str, Set[str]] = {}  # interface -> set of IPs
        self._lock = threading.Lock()
        self._scanning: Dict[str, bool] = {}  # interface -> is_scanning

    def _get_interface_network(self, interface_name: str, interface_ip: str) -> Optional[ipaddress.IPv4Network]:
        """
        根据接口 IP 推断子网

        对于 link-local (169.254.x.x) 使用 /16
        对于其他地址使用 /24

        Args:
            interface_name: 接口名称
            interface_ip: 接口 IP 地址

        Returns:
            IPv4 网络对象，失败返回 None
        """
        try:
            if interface_ip.startswith(self.LINK_LOCAL_PREFIX):
                return ipaddress.IPv4Network(f"{interface_ip}/16", strict=False)
            else:
                return ipaddress.IPv4Network(f"{interface_ip}/24", strict=False)
        except Exception as e:
            logger.error("推断接口 %s 子网失败: %s", interface_name, e)
            return None

    def _generate_target_ips(
        self,
        interface_ip: str,
        network: ipaddress.IPv4Network,
    ) -> List[str]:
        """
        生成需要扫描的目标 IP 列表

        对于 169.254.x.x/16 使用优化扫描顺序
        对于其他网络使用标准主机列表

        Args:
            interface_ip: 本机接口 IP
            network: 目标网络

        Returns:
            目标 IP 列表
        """
        if interface_ip.startswith(self.LINK_LOCAL_PREFIX):
            # link-local 优化扫描
            return self._generate_link_local_targets(interface_ip)
        else:
            # 标准子网扫描
            return [str(ip) for ip in network.hosts() if str(ip) != interface_ip]

    def _generate_link_local_targets(self, interface_ip: str) -> List[str]:
        """
        生成 169.254.x.x/16 的优化扫描目标

        策略：先扫与接口同 /24 段，再扫常见段，最后扫其余段

        Args:
            interface_ip: 本机 169.254.x.x 地址

        Returns:
            优化排序的目标 IP 列表
        """
        parts = interface_ip.split(".")
        third_octet = int(parts[2])

        # 优先扫描的 /24 段
        priority_segments = [third_octet, 1, 2, 100, 137, 200, 254]

        # 去重保持顺序
        seen: Set[int] = set()
        ordered_segments: List[int] = []
        for seg in priority_segments:
            if seg not in seen and 0 <= seg <= 255:
                seen.add(seg)
                ordered_segments.append(seg)

        for seg in range(0, 256):
            if seg not in seen:
                seen.add(seg)
                ordered_segments.append(seg)

        result: List[str] = []
        for seg in ordered_segments:
            for host in range(1, 255):
                ip = f"169.254.{seg}.{host}"
                if ip != interface_ip:
                    result.append(ip)

        return result

    def _arp_scan_batch(
        self,
        targets: List[str],
        interface: str,
        timeout: float = 2.0,
        retry: int = 1,
    ) -> List[ScanResult]:
        """
        对一批目标 IP 执行 ARP 扫描

        使用 scapy 的 srp 发送 ARP 请求并收集响应

        Args:
            targets: 目标 IP 列表
            interface: 使用的网卡接口名
            timeout: 超时时间（秒）
            retry: 重试次数

        Returns:
            扫描结果列表
        """
        results: List[ScanResult] = []

        if not targets:
            return results

        try:
            # 构造 ARP 请求包
            arp_requests = []
            for ip in targets:
                arp = ARP(pdst=ip)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether / arp
                arp_requests.append(packet)

            # 发送 ARP 请求
            # 注意：scapy 接口名在不同平台可能不同
            iface = self._resolve_scapy_interface(interface)

            answered, unanswered = srp(
                arp_requests,
                iface=iface,
                timeout=timeout,
                retry=retry,
                verbose=0,
                inter=0.01,  # 包间间隔，避免拥塞
            )

            # 解析响应
            for sent, received in answered:
                ip = received.psrc
                mac = received.hwsrc
                results.append(ScanResult(
                    ip=ip,
                    mac=mac,
                    interface=interface,
                ))

        except PermissionError:
            logger.error("ARP 扫描需要管理员权限！请以管理员身份运行程序。")
        except Exception as e:
            logger.error("ARP 扫描失败 (接口: %s): %s", interface, e)

        return results

    def _resolve_scapy_interface(self, interface_name: str) -> str:
        """
        将系统接口名解析为 scapy 可用的接口名

        scapy 在 Windows 上使用接口的 GUID 或描述名
        在 Linux/macOS 上使用接口名如 eth0, en0

        Args:
            interface_name: 系统接口名

        Returns:
            scapy 可用的接口名
        """
        system = platform.system().lower()

        if system == "windows":
            # Windows: 尝试匹配 scapy 的接口列表
            try:
                for iface_name, iface_obj in conf.ifaces.items():
                    # scapy 在 Windows 上的接口描述可能包含系统接口名
                    iface_desc = str(iface_obj).lower()
                    if interface_name.lower() in iface_desc:
                        return iface_name
            except Exception:
                pass
            # 如果找不到匹配，返回原名让 scapy 尝试
            return interface_name
        else:
            # Linux/macOS: 直接使用接口名
            return interface_name

    def scan_interface(self, interface_name: str, interface_ip: str) -> List[ScanResult]:
        """
        对指定接口的子网执行完整 ARP 扫描

        Args:
            interface_name: 接口名称
            interface_ip: 接口 IP 地址

        Returns:
            扫描结果列表
        """
        with self._lock:
            if self._scanning.get(interface_name, False):
                logger.info("接口 %s 正在扫描中，跳过", interface_name)
                return []
            self._scanning[interface_name] = True

        try:
            logger.info("开始扫描接口 %s (IP: %s)", interface_name, interface_ip)

            # 通知扫描开始
            if self._on_scan_start:
                self._on_scan_start(interface_name)

            # 获取子网
            network = self._get_interface_network(interface_name, interface_ip)
            if network is None:
                return []

            # 生成目标 IP
            targets = self._generate_target_ips(interface_ip, network)
            total = len(targets)
            logger.info("扫描目标数量: %d (子网: %s)", total, network)

            # 分批扫描
            all_results: List[ScanResult] = []
            scanned = 0

            for i in range(0, total, self.BATCH_SIZE):
                batch = targets[i:i + self.BATCH_SIZE]
                batch_results = self._arp_scan_batch(
                    batch, interface_name,
                    timeout=self.ARP_TIMEOUT,
                    retry=self.ARP_RETRY,
                )

                scanned += len(batch)

                # 更新进度
                if self._on_scan_progress:
                    self._on_scan_progress(interface_name, scanned, total)

                # 通知新发现的设备
                for result in batch_results:
                    with self._lock:
                        known = self._known_devices.setdefault(interface_name, set())
                        result.is_new = result.ip not in known
                        known.add(result.ip)

                    if self._on_device_found and result.is_new:
                        self._on_device_found(result)

                    all_results.append(result)

                logger.debug(
                    "批次 %d/%d 完成，发现 %d 个设备",
                    i // self.BATCH_SIZE + 1,
                    (total + self.BATCH_SIZE - 1) // self.BATCH_SIZE,
                    len(batch_results),
                )

            # 过滤掉本机 IP
            all_results = [r for r in all_results if r.ip != interface_ip]

            # 通知扫描完成
            if self._on_scan_complete:
                self._on_scan_complete(interface_name, all_results)

            logger.info("扫描完成，共发现 %d 个设备", len(all_results))
            return all_results

        except Exception as e:
            logger.error("扫描接口 %s 时发生错误: %s", interface_name, e)
            return []
        finally:
            with self._lock:
                self._scanning[interface_name] = False

    def scan_interface_async(
        self,
        interface_name: str,
        interface_ip: str,
    ) -> threading.Thread:
        """
        异步扫描指定接口

        Args:
            interface_name: 接口名称
            interface_ip: 接口 IP 地址

        Returns:
            扫描线程
        """
        thread = threading.Thread(
            target=self.scan_interface,
            args=(interface_name, interface_ip),
            daemon=True,
        )
        thread.start()
        return thread

    def is_scanning(self, interface_name: str) -> bool:
        """检查指定接口是否正在扫描"""
        with self._lock:
            return self._scanning.get(interface_name, False)

    def clear_known_devices(self, interface_name: Optional[str] = None) -> None:
        """
        清除已知设备记录

        Args:
            interface_name: 指定接口名，None 则清除所有
        """
        with self._lock:
            if interface_name:
                self._known_devices.pop(interface_name, None)
            else:
                self._known_devices.clear()

    def get_known_devices(self, interface_name: Optional[str] = None) -> Dict[str, Set[str]]:
        """
        获取已知设备记录

        Args:
            interface_name: 指定接口名，None 则返回所有

        Returns:
            接口名到 IP 集合的映射
        """
        with self._lock:
            if interface_name:
                return {interface_name: self._known_devices.get(interface_name, set()).copy()}
            return {k: v.copy() for k, v in self._known_devices.items()}


def check_admin_privilege() -> bool:
    """
    检查是否以管理员权限运行

    Returns:
        是否有管理员权限
    """
    system = platform.system().lower()
    try:
        if system == "windows":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0  # type: ignore[attr-defined]
        else:
            import os
            return os.geteuid() == 0
    except Exception:
        return False


def check_scapy_available() -> bool:
    """
    检查 scapy 是否可用

    Returns:
        scapy 是否可用
    """
    try:
        from scapy.all import conf  # noqa: F401
        return True
    except ImportError:
        return False
