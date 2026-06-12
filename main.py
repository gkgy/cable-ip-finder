"""
CableLink IP Finder - 入口文件

启动 GUI 应用。
"""

import logging
import sys
import tkinter as tk

from gui import CableLinkGUI


def setup_logging() -> None:
    """配置日志"""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def main() -> None:
    """主入口函数"""
    setup_logging()
    logger = logging.getLogger(__name__)

    logger.info("CableLink IP Finder 启动中...")

    # 检查 Python 版本
    if sys.version_info < (3, 10):
        print("错误: 需要 Python 3.10 或更高版本")
        sys.exit(1)

    # 检查依赖
    try:
        import psutil  # noqa: F401
    except ImportError:
        print("错误: 缺少 psutil 依赖，请运行: pip install -r requirements.txt")
        sys.exit(1)

    try:
        from scapy.all import conf  # noqa: F401
    except ImportError:
        print("错误: 缺少 scapy 依赖，请运行: pip install -r requirements.txt")
        sys.exit(1)

    # 创建主窗口
    root = tk.Tk()

    # 设置 DPI 感知（Windows）
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
    except Exception:
        pass

    # 创建应用
    app = CableLinkGUI(root)

    # 窗口关闭处理
    def on_closing() -> None:
        logger.info("正在关闭...")
        app.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_closing)

    # 启动
    app.start()

    logger.info("CableLink IP Finder 已启动")

    # 进入主循环
    root.mainloop()


if __name__ == "__main__":
    main()
