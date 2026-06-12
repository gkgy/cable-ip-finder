"""
CableLink IP Finder - tkinter GUI 界面模块

提供图形界面，实时显示网卡状态、扫描进度和发现的设备。
"""

import logging
import platform
import tkinter as tk
from tkinter import ttk, messagebox
from typing import Dict, List, Optional

from monitor import InterfaceInfo, NetworkMonitor
from scanner import ARPScanner, ScanResult, check_admin_privilege

logger = logging.getLogger(__name__)


class CableLinkGUI:
    """
    CableLink IP Finder 主界面

    功能：
    - 显示当前所有网络接口及其状态和 IP
    - 检测到新连接时自动扫描
    - 显示扫描进度
    - 展示发现的对端 IP 列表（高亮新发现的）
    - 一键复制 IP 地址
    - 手动扫描按钮
    """

    # 界面配色
    COLOR_BG = "#f5f5f5"
    COLOR_CARD = "#ffffff"
    COLOR_PRIMARY = "#2196F3"
    COLOR_SUCCESS = "#4CAF50"
    COLOR_WARNING = "#FF9800"
    COLOR_DANGER = "#F44336"
    COLOR_TEXT = "#333333"
    COLOR_TEXT_SECONDARY = "#666666"
    COLOR_HIGHLIGHT = "#E3F2FD"
    COLOR_NEW_DEVICE = "#C8E6C9"

    def __init__(self, root: tk.Tk) -> None:
        """
        初始化 GUI

        Args:
            root: tkinter 根窗口
        """
        self.root = root
        self.root.title("CableLink IP Finder - 网线直连 IP 发现工具")
        self.root.geometry("800x600")
        self.root.minsize(700, 500)
        self.root.configure(bg=self.COLOR_BG)

        # 核心组件
        self.monitor = NetworkMonitor(
            on_new_connection=self._on_new_connection,
            on_status_change=self._on_status_change,
        )
        self.scanner = ARPScanner(
            on_scan_start=self._on_scan_start,
            on_scan_progress=self._on_scan_progress,
            on_scan_complete=self._on_scan_complete,
            on_device_found=self._on_device_found,
        )

        # 状态
        self._current_interfaces: Dict[str, InterfaceInfo] = {}
        self._discovered_devices: List[ScanResult] = []
        self._scanning_interface: Optional[str] = None

        # 构建 UI
        self._build_ui()

        # 检查管理员权限
        self._check_privileges()

    def _build_ui(self) -> None:
        """构建界面布局"""
        # 主容器
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        # 配置 ttk 样式
        style = ttk.Style()
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Subtitle.TLabel", font=("Microsoft YaHei UI", 10))
        style.configure("Card.TFrame", background=self.COLOR_CARD)
        style.configure(
            "Primary.TButton",
            font=("Microsoft YaHei UI", 10),
        )
        style.configure(
            "Status.TLabel",
            font=("Microsoft YaHei UI", 9),
            foreground=self.COLOR_TEXT_SECONDARY,
        )

        # ===== 标题区域 =====
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(
            header_frame,
            text="🔌 CableLink IP Finder",
            style="Title.TLabel",
        ).pack(side=tk.LEFT)

        self._status_label = ttk.Label(
            header_frame,
            text="就绪",
            style="Status.TLabel",
        )
        self._status_label.pack(side=tk.RIGHT, pady=5)

        # ===== 网络接口列表 =====
        iface_frame = ttk.LabelFrame(main_frame, text=" 网络接口 ", padding=8)
        iface_frame.pack(fill=tk.X, pady=(0, 8))

        # 接口列表 Treeview
        columns = ("interface", "status", "ip", "type")
        self._iface_tree = ttk.Treeview(
            iface_frame,
            columns=columns,
            show="headings",
            height=5,
        )
        self._iface_tree.heading("interface", text="接口名称")
        self._iface_tree.heading("status", text="状态")
        self._iface_tree.heading("ip", text="IP 地址")
        self._iface_tree.heading("type", text="类型")

        self._iface_tree.column("interface", width=200, minwidth=150)
        self._iface_tree.column("status", width=80, minwidth=60)
        self._iface_tree.column("ip", width=300, minwidth=200)
        self._iface_tree.column("type", width=100, minwidth=80)

        # 滚动条
        iface_scroll = ttk.Scrollbar(iface_frame, orient=tk.VERTICAL, command=self._iface_tree.yview)
        self._iface_tree.configure(yscrollcommand=iface_scroll.set)

        self._iface_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        iface_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # 绑定双击事件 - 手动扫描选中接口
        self._iface_tree.bind("<Double-1>", self._on_iface_double_click)

        # ===== 操作按钮区 =====
        action_frame = ttk.Frame(main_frame)
        action_frame.pack(fill=tk.X, pady=(0, 8))

        self._scan_btn = ttk.Button(
            action_frame,
            text="🔍 手动扫描选中接口",
            command=self._on_manual_scan,
            style="Primary.TButton",
        )
        self._scan_btn.pack(side=tk.LEFT, padx=(0, 8))

        self._scan_all_btn = ttk.Button(
            action_frame,
            text="🌐 扫描所有以太网接口",
            command=self._on_scan_all,
            style="Primary.TButton",
        )
        self._scan_all_btn.pack(side=tk.LEFT, padx=(0, 8))

        self._clear_btn = ttk.Button(
            action_frame,
            text="🗑️ 清除结果",
            command=self._on_clear_results,
        )
        self._clear_btn.pack(side=tk.LEFT)

        # 扫描进度条
        self._progress_var = tk.DoubleVar(value=0)
        self._progress_bar = ttk.Progressbar(
            action_frame,
            variable=self._progress_var,
            maximum=100,
            length=200,
            mode="determinate",
        )
        self._progress_bar.pack(side=tk.RIGHT, padx=(8, 0))

        self._progress_label = ttk.Label(
            action_frame,
            text="",
            style="Status.TLabel",
        )
        self._progress_label.pack(side=tk.RIGHT)

        # ===== 发现的设备列表 =====
        device_frame = ttk.LabelFrame(main_frame, text=" 发现的设备 ", padding=8)
        device_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        dev_columns = ("ip", "mac", "interface", "status")
        self._device_tree = ttk.Treeview(
            device_frame,
            columns=dev_columns,
            show="headings",
            height=8,
        )
        self._device_tree.heading("ip", text="IP 地址")
        self._device_tree.heading("mac", text="MAC 地址")
        self._device_tree.heading("interface", text="接口")
        self._device_tree.heading("status", text="状态")

        self._device_tree.column("ip", width=180, minwidth=150)
        self._device_tree.column("mac", width=180, minwidth=150)
        self._device_tree.column("interface", width=150, minwidth=100)
        self._device_tree.column("status", width=100, minwidth=80)

        # 配置标签样式
        self._device_tree.tag_configure("new", background=self.COLOR_NEW_DEVICE)
        self._device_tree.tag_configure("normal", background=self.COLOR_CARD)

        # 滚动条
        dev_scroll = ttk.Scrollbar(device_frame, orient=tk.VERTICAL, command=self._device_tree.yview)
        self._device_tree.configure(yscrollcommand=dev_scroll.set)

        self._device_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        dev_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # 绑定双击复制 IP
        self._device_tree.bind("<Double-1>", self._on_device_double_click)

        # ===== 底部状态栏 =====
        footer_frame = ttk.Frame(main_frame)
        footer_frame.pack(fill=tk.X)

        ttk.Label(
            footer_frame,
            text="💡 提示：插上网线后自动扫描 | 双击接口手动扫描 | 双击设备复制 IP",
            style="Status.TLabel",
        ).pack(side=tk.LEFT)

        self._admin_label = ttk.Label(
            footer_frame,
            text="",
            style="Status.TLabel",
        )
        self._admin_label.pack(side=tk.RIGHT)

    def _check_privileges(self) -> None:
        """检查管理员权限并提示"""
        if check_admin_privilege():
            self._admin_label.configure(text="✅ 管理员权限", foreground=self.COLOR_SUCCESS)
        else:
            self._admin_label.configure(text="⚠️ 需要管理员权限", foreground=self.COLOR_WARNING)
            self.root.after(
                500,
                lambda: messagebox.showwarning(
                    "权限不足",
                    "ARP 扫描需要管理员权限！\n\n"
                    "请以管理员身份重新运行本程序：\n"
                    "  Windows: 右键 → 以管理员身份运行\n"
                    "  macOS/Linux: 使用 sudo 运行",
                ),
            )

    def _update_interface_list(self, interfaces: Dict[str, InterfaceInfo]) -> None:
        """
        更新网络接口列表显示

        Args:
            interfaces: 接口信息字典
        """
        # 清空现有列表
        for item in self._iface_tree.get_children():
            self._iface_tree.delete(item)

        # 先显示以太网接口，再显示其他
        sorted_ifaces = sorted(
            interfaces.items(),
            key=lambda x: (not x[1].is_ethernet, not x[1].is_up, x[0]),
        )

        for name, info in sorted_ifaces:
            status = "🟢 已连接" if info.is_up else "🔴 未连接"
            ip_str = ", ".join(info.ips) if info.ips else "无"
            iface_type = "以太网" if info.is_ethernet else "其他"
            speed_str = f" ({info.speed}Mbps)" if info.is_up and info.speed > 0 else ""

            item_id = self._iface_tree.insert(
                "",
                tk.END,
                values=(name, status + speed_str, ip_str, iface_type),
            )

            # 以太网接口高亮
            if info.is_ethernet and info.is_up:
                self._iface_tree.item(item_id, tags=("ethernet_up",))

        # 配置以太网接口标签
        self._iface_tree.tag_configure("ethernet_up", background=self.COLOR_HIGHLIGHT)

    def _add_device_to_list(self, result: ScanResult) -> None:
        """
        添加发现的设备到列表

        Args:
            result: 扫描结果
        """
        # 检查是否已存在（同 IP + 同接口）
        for item in self._device_tree.get_children():
            values = self._device_tree.item(item, "values")
            if values and values[0] == result.ip and values[2] == result.interface:
                # 已存在，更新状态
                tag = "new" if result.is_new else "normal"
                self._device_tree.item(item, values=(
                    result.ip,
                    result.mac,
                    result.interface,
                    "🆕 新发现" if result.is_new else "已知",
                ), tags=(tag,))
                return

        # 新增
        tag = "new" if result.is_new else "normal"
        self._device_tree.insert(
            "",
            tk.END,
            values=(
                result.ip,
                result.mac,
                result.interface,
                "🆕 新发现" if result.is_new else "已知",
            ),
            tags=(tag,),
        )

    # ===== 监控器回调 =====

    def _on_new_connection(self, iface: InterfaceInfo) -> None:
        """检测到新连接时自动触发扫描"""
        if not iface.ips:
            logger.info("接口 %s UP 但无 IP，等待分配", iface.name)
            self._set_status(f"检测到 {iface.name} 已连接，等待 IP 分配...")
            return

        # 延迟 3 秒再扫描，等待 IP 稳定
        self._set_status(f"检测到 {iface.name} 新连接，3 秒后自动扫描...")
        self.root.after(3000, lambda: self._start_scan(iface.name, iface.ips[0]))

    def _on_status_change(self, interfaces: Dict[str, InterfaceInfo]) -> None:
        """接口状态变化时更新列表"""
        self._current_interfaces = interfaces
        self.root.after(0, lambda: self._update_interface_list(interfaces))

    # ===== 扫描器回调 =====

    def _on_scan_start(self, interface: str) -> None:
        """扫描开始"""
        self._scanning_interface = interface
        self.root.after(0, lambda: self._set_status(f"正在扫描 {interface}..."))
        self.root.after(0, lambda: self._progress_var.set(0))

    def _on_scan_progress(self, interface: str, scanned: int, total: int) -> None:
        """扫描进度更新"""
        if total > 0:
            progress = (scanned / total) * 100
            self.root.after(0, lambda: self._progress_var.set(progress))
            self.root.after(
                0,
                lambda: self._progress_label.configure(text=f"{scanned}/{total}"),
            )

    def _on_scan_complete(self, interface: str, results: List[ScanResult]) -> None:
        """扫描完成"""
        self._scanning_interface = None
        count = len(results)
        self.root.after(0, lambda: self._set_status(f"扫描完成，发现 {count} 个设备"))
        self.root.after(0, lambda: self._progress_var.set(100))
        self.root.after(0, lambda: self._progress_label.configure(text="完成"))
        # 3 秒后重置进度条
        self.root.after(3000, lambda: self._progress_var.set(0))
        self.root.after(3000, lambda: self._progress_label.configure(text=""))

    def _on_device_found(self, result: ScanResult) -> None:
        """发现新设备"""
        self._discovered_devices.append(result)
        self.root.after(0, lambda: self._add_device_to_list(result))

    # ===== 用户操作 =====

    def _on_manual_scan(self) -> None:
        """手动扫描选中接口"""
        selection = self._iface_tree.selection()
        if not selection:
            messagebox.showinfo("提示", "请先选择一个网络接口")
            return

        item = selection[0]
        values = self._iface_tree.item(item, "values")
        if not values:
            return

        iface_name = values[0]
        iface_info = self._current_interfaces.get(iface_name)
        if not iface_info:
            messagebox.showerror("错误", f"无法获取接口 {iface_name} 的信息")
            return

        if not iface_info.is_up:
            messagebox.showwarning("提示", f"接口 {iface_name} 未连接，请先插上网线")
            return

        if not iface_info.ips:
            messagebox.showwarning("提示", f"接口 {iface_name} 没有分配 IP 地址，请稍等")
            return

        self._start_scan(iface_name, iface_info.ips[0])

    def _on_scan_all(self) -> None:
        """扫描所有 UP 的以太网接口"""
        ethernet_up = [
            (name, info) for name, info in self._current_interfaces.items()
            if info.is_ethernet and info.is_up and info.ips
        ]

        if not ethernet_up:
            messagebox.showinfo("提示", "没有找到已连接的以太网接口")
            return

        for name, info in ethernet_up:
            self._start_scan(name, info.ips[0])

    def _on_clear_results(self) -> None:
        """清除扫描结果"""
        for item in self._device_tree.get_children():
            self._device_tree.delete(item)
        self._discovered_devices.clear()
        self.scanner.clear_known_devices()
        self._set_status("已清除结果")

    def _on_iface_double_click(self, event: tk.Event) -> None:
        """双击接口触发扫描"""
        self._on_manual_scan()

    def _on_device_double_click(self, event: tk.Event) -> None:
        """双击设备复制 IP 地址"""
        selection = self._device_tree.selection()
        if not selection:
            return

        item = selection[0]
        values = self._device_tree.item(item, "values")
        if values and values[0]:
            ip = values[0]
            self.root.clipboard_clear()
            self.root.clipboard_append(ip)
            self._set_status(f"已复制 IP: {ip}")

    def _start_scan(self, interface_name: str, interface_ip: str) -> None:
        """
        开始扫描指定接口

        Args:
            interface_name: 接口名称
            interface_ip: 接口 IP
        """
        if self.scanner.is_scanning(interface_name):
            self._set_status(f"{interface_name} 正在扫描中，请稍候")
            return

        if not check_admin_privilege():
            messagebox.showwarning(
                "权限不足",
                "ARP 扫描需要管理员权限！\n请以管理员身份重新运行。",
            )
            return

        self.scanner.scan_interface_async(interface_name, interface_ip)

    def _set_status(self, text: str) -> None:
        """更新状态栏文字"""
        self._status_label.configure(text=text)

    def start(self) -> None:
        """启动应用"""
        # 初始加载接口列表
        interfaces = self.monitor.get_all_interfaces()
        self._current_interfaces = interfaces
        self._update_interface_list(interfaces)

        # 启动网卡监控
        self.monitor.start()
        self._set_status("监控中 - 插上网线自动扫描")

    def stop(self) -> None:
        """停止应用"""
        self.monitor.stop()
