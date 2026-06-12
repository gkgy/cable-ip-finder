# CableLink IP Finder

网线直连自动发现对端 IP 的桌面工具。

## 功能

- **自动检测**：插上网线后自动发现对端电脑的 IP 地址
- **ARP 扫描**：通过 ARP 协议快速发现同网段设备
- **实时监控**：持续监控网卡状态，新连接自动触发扫描
- **一键复制**：双击发现的 IP 即可复制到剪贴板
- **跨平台**：主要支持 Windows，兼容 macOS/Linux

## 安装

### 1. 安装 Python 3.10+

下载地址：https://www.python.org/downloads/

### 2. 安装依赖

```bash
pip install -r requirements.txt
```

### 3. Windows 用户：安装 Npcap

scapy 在 Windows 上需要 Npcap 驱动：

- 下载：https://npcap.com/
- 安装时**勾选** "Install Npcap in WinPcap API-compatible Mode"

## 使用

### Windows（推荐）

双击 `start.bat`，会自动请求管理员权限。

### 命令行启动

**Windows（管理员 CMD/PowerShell）：**
```cmd
python main.py
```

**macOS/Linux：**
```bash
sudo python3 main.py
```

> ⚠️ ARP 扫描需要管理员/root 权限，否则无法发现设备。

## 工作原理

1. 启动后持续监控网卡状态（每 2 秒轮询一次）
2. 检测到新的以太网连接（网线插入）→ 自动触发 ARP 扫描
3. 扫描该接口所在子网的所有 IP 地址
4. 过滤掉本机 IP，其余即为对端设备 IP
5. 在界面中展示结果

### Link-Local 地址优化

网线直连时，两台电脑通常会自动获取 `169.254.x.x` 的 link-local 地址（APIPA）。
该子网有 65536 个地址，全扫描太慢，本工具采用优化策略：

- 优先扫描与本机同 /24 的 254 个地址
- 再扫描常见 /24 段（1, 2, 100, 137, 200, 254）
- 最后扫描其余段

### 其他场景

如果一端开启了 ICS（Internet 连接共享），另一端会获取 `192.168.x.x` 地址，
此时使用 /24 子网扫描，仅需 254 个地址，速度很快。

## 依赖

| 库 | 版本 | 说明 |
|---|---|---|
| psutil | ≥5.9.0 | 网卡状态监控 |
| scapy | ≥2.5.0 | ARP 扫描 |

## 故障排除

| 问题 | 解决方案 |
|---|---|
| 提示"权限不足" | 以管理员身份运行（Windows）或使用 sudo（macOS/Linux） |
| 扫描无结果 | 确认 Npcap 已安装且勾选了 WinPcap 兼容模式 |
| 接口显示但无 IP | 等待几秒让系统完成 IP 自动分配（APIPA 需要约 30 秒） |
| macOS 上找不到接口 | macOS 的以太网接口通常名为 en0、en1 等 |
