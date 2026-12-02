# 校园网网络诊断工具

一个**完全离线可用、零第三方依赖**的 Windows 桌面网络诊断工具（基于 Python 标准库 + Tkinter）。即使电脑完全断网、或处于校园网“已连接但无 Internet”状态，也能完成全链路分层排查，并在检测到校园网未认证时**自动跳转到默认浏览器打开认证页面**。

---

## 主要功能

1. **纯离线分层诊断（6 步自动排查）**
   - **网卡与物理/Wi-Fi 连接**：调用 `netsh interface show interface` 与 `netsh wlan show interfaces`，检测网线、Wi-Fi 状态与信号强度（兼容中/英文 Windows）。
   - **IP 与网关配置**：解析 `ipconfig /all`，自动识别 `169.254.x.x`（DHCP 获取失败）或缺失默认网关等问题。
   - **系统代理设置**：读取 Windows 注册表代理状态，提醒因开启代理/VPN 导致认证页无法弹出的问题。
   - **默认网关连通性**：通过 `ping` 检查网关是否可达（对禁 Ping 的校园网网关仅作提醒而不误判中断）。
   - **DNS 域名解析**：测试本机域名解析是否正常，并识别校园网未认证前常见的内网 IP 劫持。
   - **校园网认证 / 强制门户检测（Captive Portal）**：绕过本机系统代理、直连探测标准 HTTP 校验节点（Microsoft / MIUI / Huawei / Apple），精准捕获 `301/302` 重定向或网页内的跳转脚本，自动提取校园网登录页地址。
2. **未认证自动跳转浏览器**
   - 默认勾选“检测到未认证时自动打开浏览器认证页”，诊断到未认证后自动调用默认浏览器打开认证页面；也支持配置“备用认证地址”（保存在同目录 `config.json`）。
3. **常用一键修复与报告导出**
   - 内置 **打开认证页**、**刷新 DNS**（`ipconfig /flushdns`）、**重置 IP**（`ipconfig /release` + `/renew`）、**导出诊断报告（TXT）**。

---

## 直接运行源码

确保电脑已安装 Python 3.8+（Windows 安装时自带 Tkinter），在当前目录打开命令行运行：

```bash
python network_diagnose.py
```

---

## 打包成独立 EXE（可在无 Python 的电脑运行）

### 方式一：一键打包（推荐）

在**有网环境下**双击运行本目录下的 [`build_exe.bat`](build_exe.bat)（或右键“在终端中运行”）。脚本会自动检测并安装 PyInstaller，完成后会在 `dist` 文件夹生成独立可执行文件：

```text
dist\校园网网络诊断工具.exe
```

### 方式二：手动命令打包

打开 CMD / PowerShell，进入项目目录后依次执行：

```bash
pip install pyinstaller -i https://pypi.tuna.tsinghua.edu.cn/simple
pyinstaller --onefile --noconsole --clean --name "校园网网络诊断工具" network_diagnose.py
```

参数说明：
- `--onefile`：打包成单个 `.exe` 文件，方便拷贝到任意 Windows 电脑直接双击使用。
- `--noconsole`：隐藏后台黑色命令行窗口，仅显示图形界面。
- `--icon=app.ico`（可选）：如果你自己准备了图标文件 `app.ico`，可加上该参数替换默认图标。

### 注意事项

- **无需管理员权限即可诊断**：日常诊断、跳转认证页、刷新 DNS 均无需管理员权限；仅在部分电脑上执行“重置 IP”或极端网络修复时，如有需要可右键“以管理员身份运行”。
- **杀毒软件误报说明**：PyInstaller 单文件打包的 `.exe` 偶尔可能被 Windows Defender 或第三方杀毒软件误报，属于打包机制常见现象，添加信任或放行即可。
