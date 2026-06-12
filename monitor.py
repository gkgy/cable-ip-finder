"""
CableLink IP Finder - 网卡状态监控模块

持续监控本机网卡状态变化，检测新连接并触发扫描。
"""

import ipaddress
import logging
import platform
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

import psutil

logger = logging.getLogger(__name__)


@dataclass
class InterfaceInfo:
    """网络接口信息"""
    name: str
    is_up: bool = False
    speed: int = 0  # Mbps
    ips: List[str] = field(default_factory=list)
    is_ethernet: bool = False

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, InterfaceInfo):
            return NotImplemented
        return self.name == other.name

    def __hash__(self) -> int:
        return hash(self.name)


class NetworkMonitor:
    """
    网卡状态监控器

    持续轮询本机网卡状态，当检测到新网卡 UP 或 IP 变化时，
    通知回调函数触发 ARP 扫描。
    """

    # 以太网接口名称关键字（跨平台识别）
    ETHERNET_KEYWORDS_WIN = ["ethernet", "local area", "以太网", "局域网"]
    ETHERNET_KEYWORDS_MAC = ["en0", "en1", "en2", "en3", "en4", "en5"]
    ETHERNET_KEYWORDS_LINUX = ["eth", "enp", "ens", "eno"]

    def __init__(
        self,
        on_new_connection: Optional[Callable[[InterfaceInfo], None]] = None,
        on_status_change: Optional[Callable[[Dict[str, InterfaceInfo]], None]] = None,
        poll_interval: float = 2.0,
    ) -> None:
        """
        初始化网卡监控器

        Args:
            on_new_connection: 检测到新连接时的回调，参数为接口信息
            on_status_change: 接口状态变化时的回调，参数为所有接口信息字典
            poll_interval: 轮询间隔（秒）
        """
        self._on_new_connection = on_new_connection
        self._on_status_change = on_status_change
        self._poll_interval = poll_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._previous_interfaces: Dict[str, InterfaceInfo] = {}
        self._lock = threading.Lock()

    def _is_ethernet_interface(self, name: str) -> bool:
        """
        判断接口是否为以太网接口

        Args:
            name: 接口名称

        Returns:
            是否为以太网接口
        """
        name_lower = name.lower()
        system = platform.system().lower()

        if system == "windows":
            keywords = self.ETHERNET_KEYWORDS_WIN
        elif system == "darwin":
            keywords = self.ETHERNET_KEYWORDS_MAC
        else:
            keywords = self.ETHERNET_KEYWORDS_LINUX

        return any(kw in name_lower for kw in keywords)

    def _get_interface_info(self, name: str) -> InterfaceInfo:
        """
        获取指定接口的详细信息

        Args:
            name: 接口名称

        Returns:
            接口信息对象
        """
        info = InterfaceInfo(
            name=name,
            is_ethernet=self._is_ethernet_interface(name),
        )

        # 获取接口统计/状态信息
        try:
            stats = psutil.net_if_stats().get(name)
            if stats:
                info.is_up = stats.isup
                info.speed = stats.speed
        except Exception as e:
            logger.warning("获取接口 %s 状态失败: %s", name, e)

        # 获取接口 IP 地址
        try:
            addrs = psutil.net_if_addrs().get(name, [])
            for addr in addrs:
                if addr.family == 2:  # AF_INET (IPv4)
                    ip_str = addr.address
                    # 过滤掉 None 和空字符串
                    if ip_str and ip_str != "0.0.0.0":
                        info.ips.append(ip_str)
        except Exception as e:
            logger.warning("获取接口 %s IP 地址失败: %s", name, e)

        return info

    def get_all_interfaces(self) -> Dict[str, InterfaceInfo]:
        """
        获取当前所有网络接口信息

        Returns:
            接口名称到接口信息的映射字典
        """
        interfaces: Dict[str, InterfaceInfo] = {}
        try:
            all_names = set(psutil.net_if_stats().keys()) | set(psutil.net_if_addrs().keys())
            for name in all_names:
                interfaces[name] = self._get_interface_info(name)
        except Exception as e:
            logger.error("获取网络接口列表失败: %s", e)
        return interfaces

    def _detect_changes(self, current: Dict[str, InterfaceInfo]) -> List[InterfaceInfo]:
        """
        检测接口状态变化，返回需要扫描的接口列表

        检测逻辑：
        1. 之前 DOWN 现在 UP 的以太网接口 → 需要扫描
        2. 之前 UP 且 IP 列表发生变化的以太网接口 → 需要扫描
        3. 新出现的且已经 UP 的以太网接口 → 需要扫描

        Args:
            current: 当前接口信息

        Returns:
            需要触发扫描的接口列表
        """
        to_scan: List[InterfaceInfo] = []

        for name, info in current.items():
            if not info.is_ethernet:
                continue

            prev = self._previous_interfaces.get(name)

            if prev is None:
                # 新出现的接口，如果已经 UP 则扫描
                if info.is_up and info.ips:
                    logger.info("检测到新的以太网接口: %s (IP: %s)", name, info.ips)
                    to_scan.append(info)
            else:
                # 已有接口，检查状态变化
                # 情况1: 从 DOWN 变为 UP
                if not prev.is_up and info.is_up:
                    logger.info("接口 %s 从 DOWN 变为 UP", name)
                    to_scan.append(info)
                # 情况2: IP 地址发生变化
                elif info.is_up and set(info.ips) != set(prev.ips):
                    new_ips = set(info.ips) - set(prev.ips)
                    if new_ips:
                        logger.info("接口 %s IP 地址变化，新增: %s", name, new_ips)
                        to_scan.append(info)

        return to_scan

    def _poll_loop(self) -> None:
        """轮询主循环"""
        logger.info("网卡监控启动，轮询间隔: %.1f 秒", self._poll_interval)

        while self._running:
            try:
                current = self.get_all_interfaces()

                with self._lock:
                    changed_interfaces = self._detect_changes(current)
                    self._previous_interfaces = dict(current)

                # 通知状态变化
                if self._on_status_change:
                    try:
                        self._on_status_change(current)
                    except Exception as e:
                        logger.error("状态变化回调异常: %s", e)

                # 通知新连接
                for iface in changed_interfaces:
                    if self._on_new_connection:
                        try:
                            self._on_new_connection(iface)
                        except Exception as e:
                            logger.error("新连接回调异常: %s", e)

            except Exception as e:
                logger.error("轮询异常: %s", e)

            time.sleep(self._poll_interval)

    def start(self) -> None:
        """启动网卡监控"""
        if self._running:
            return

        # 初始化当前接口快照
        self._previous_interfaces = self.get_all_interfaces()
        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        logger.info("网卡监控已启动")

    def stop(self) -> None:
        """停止网卡监控"""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        self._thread = None
        logger.info("网卡监控已停止")

    @property
    def is_running(self) -> bool:
        """监控器是否正在运行"""
        return self._running


def get_subnet_ips(interface_ip: str, prefix_len: int) -> List[str]:
    """
    获取指定子网的所有 IP 地址

    Args:
        interface_ip: 接口 IP 地址
        prefix_len: 子网前缀长度

    Returns:
        子网内所有 IP 地址列表（排除网络地址和广播地址）
    """
    try:
        network = ipaddress.IPv4Network(f"{interface_ip}/{prefix_len}", strict=False)
        return [str(ip) for ip in network.hosts()]
    except Exception as e:
        logger.error("计算子网 IP 失败: %s", e)
        return []


def get_link_local_scan_order(interface_ip: str) -> List[str]:
    """
    针对 169.254.x.x/16 子网的优化扫描顺序

    全扫描 65536 个地址太慢，采用优化策略：
    1. 先扫描与接口 IP 在同一 /24 的地址
    2. 再扫描常见的 /24 段（1, 2, 100, 137, 200, 254）
    3. 最后扫描其余 /24 段

    Args:
        interface_ip: 接口的 169.254.x.x 地址

    Returns:
        优化排序后的 IP 地址列表
    """
    try:
        ip_obj = ipaddress.IPv4Address(interface_ip)
        if not str(ip_obj).startswith("169.254."):
            return get_subnet_ips(interface_ip, 16)

        # 提取第三段数字
        third_octet = int(interface_ip.split(".")[2])

        # 优先扫描的 /24 段
        priority_segments = [
            third_octet,  # 与本机同 /24
            1, 2, 100, 137, 200, 254,  # 常见段
        ]

        # 去重并保持顺序
        seen: Set[int] = set()
        ordered_segments: List[int] = []
        for seg in priority_segments:
            if seg not in seen and 0 <= seg <= 255:
                seen.add(seg)
                ordered_segments.append(seg)

        # 添加其余段
        for seg in range(0, 256):
            if seg not in seen:
                seen.add(seg)
                ordered_segments.append(seg)

        # 生成 IP 列表
        result: List[str] = []
        for seg in ordered_segments:
            for host in range(1, 255):
                ip = f"169.254.{seg}.{host}"
                if ip != interface_ip:
                    result.append(ip)

        return result

    except Exception as e:
        logger.error("生成优化扫描列表失败: %s", e)
        return get_subnet_ips(interface_ip, 16)
