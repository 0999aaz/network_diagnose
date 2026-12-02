# -*- coding: utf-8 -*-
"""
校园网网络诊断工具 (离线可用 · 自动识别未认证并跳转浏览器)
仅使用 Python 标准库与 Tkinter，无需安装第三方运行库即可运行或打包为独立 EXE。
"""

import ctypes
import datetime
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

try:
    import winreg
except ImportError:
    winreg = None


APP_TITLE = "校园网网络诊断工具"
CONFIG_FILENAME = "config.json"

# 轻量级纯 HTTP 强制门户探测节点（避免 HSTS/HTTPS 拦截，便于捕获 302 或门户 HTML）
CAPTIVE_PROBES = [
    {
        "name": "Microsoft Connect Test",
        "url": "http://www.msftconnecttest.com/connecttest.txt",
        "expected_code": 200,
        "expected_body": "Microsoft Connect Test",
        "mode": "exact",
    },
    {
        "name": "MIUI 204",
        "url": "http://connect.rom.miui.com/generate_204",
        "expected_code": 204,
        "expected_body": "",
        "mode": "status",
    },
    {
        "name": "Huawei HiCloud 204",
        "url": "http://connectivitycheck.platform.hicloud.com/generate_204",
        "expected_code": 204,
        "expected_body": "",
        "mode": "status",
    },
    {
        "name": "Apple Captive",
        "url": "http://captive.apple.com/hotspot-detect.html",
        "expected_code": 200,
        "expected_body": "Success",
        "mode": "contains",
    },
]

DIAGNOSTIC_ITEMS = [
    ("adapter", "1. 网卡与物理/Wi-Fi连接"),
    ("ipconfig", "2. IP 与网关配置"),
    ("proxy", "3. 系统代理设置"),
    ("gateway", "4. 默认网关连通性"),
    ("dns", "5. DNS 域名解析"),
    ("portal", "6. 校园网认证与外网检测"),
]


def get_app_dir() -> str:
    """获取程序所在目录（兼容源码运行与 PyInstaller 打包后的 exe）。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def decode_bytes(data: bytes) -> str:
    """安全解码 Windows 命令行输出，依次尝试 UTF-8、GBK、MBCS。"""
    if not data:
        return ""
    for enc in ("utf-8", "gbk", "mbcs"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def run_cmd(cmd, timeout: int = 8):
    """在无黑框模式下安全执行系统命令，返回 (returncode, stdout, stderr)。"""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=creationflags,
            shell=isinstance(cmd, str),
        )
        return (
            proc.returncode,
            decode_bytes(proc.stdout).strip(),
            decode_bytes(proc.stderr).strip(),
        )
    except subprocess.TimeoutExpired:
        return -1, "", f"命令执行超时（>{timeout}秒）"
    except OSError as exc:
        return -1, "", f"命令执行失败: {exc}"


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止 urllib 自动跟随 30x 重定向，以便直接提取校园网认证跳转地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def extract_portal_url_from_html(html: str, base_url: str) -> str:
    """从被劫持返回的网页源码中提取校园网认证跳转链接。"""
    if not html:
        return ""

    patterns = [
        # <meta http-equiv="refresh" content="0;url=http://...">
        r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*["\'][^"\']*?\burl\s*=\s*([^"\'\s>]+)',
        # location.href = "..." / window.location = "..." / top.location.href = "..."
        r'(?:window\.|top\.|self\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']',
        # location.replace("...") / location.assign("...")
        r'(?:window\.|top\.|self\.)?location\.(?:replace|assign)\(\s*["\']([^"\']+)["\']\s*\)',
    ]
    for pattern in patterns:
        match = re.search(pattern, html, flags=re.IGNORECASE)
        if match:
            candidate = match.group(1).strip()
            if candidate and not candidate.lower().startswith("javascript:"):
                return urllib.parse.urljoin(base_url, candidate)
    return ""


def is_private_or_special_ip(ip_str: str) -> bool:
    """判断 IP 是否为内网保留地址或特殊地址（常见于校园网 DNS 劫持）。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


class NetworkDiagnosticApp:
    """校园网网络诊断 GUI 主应用。"""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("860x660")
        self.root.minsize(760, 580)

        self.config_path = os.path.join(get_app_dir(), CONFIG_FILENAME)
        self.is_running = False
        self.is_action_busy = False
        self.last_portal_url = ""
        self.opened_portal_in_run = False
        self.step_results = {}

        self.auto_open_var = tk.BooleanVar(value=True)
        self.fallback_portal_var = tk.StringVar(value="")
        self.banner_text_var = tk.StringVar(value="准备就绪，即将自动开始诊断...")

        self._load_config()
        self._build_ui()

        # 启动后自动执行一次诊断
        self.root.after(300, self.start_diagnosis)

    def _load_config(self):
        """从同目录 config.json 读取配置。"""
        if not os.path.exists(self.config_path):
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.auto_open_var.set(bool(data.get("auto_open_portal", True)))
                self.fallback_portal_var.set(str(data.get("fallback_portal_url", "")).strip())
        except (OSError, json.JSONDecodeError):
            pass

    def _save_config(self):
        """保存用户设置到同目录 config.json。"""
        data = {
            "auto_open_portal": bool(self.auto_open_var.get()),
            "fallback_portal_url": self.fallback_portal_var.get().strip(),
        }
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def _build_ui(self):
        """构建简洁清晰的 Tkinter 界面。"""
        style = ttk.Style()
        try:
            if "vista" in style.theme_names():
                style.theme_use("vista")
            elif "clam" in style.theme_names():
                style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("Treeview", rowheight=28, font=("Microsoft YaHei UI", 10))
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 10, "bold"))

        main_frame = ttk.Frame(self.root, padding=14)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # 顶部标题与状态横幅
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        title_label = ttk.Label(
            header_frame,
            text=APP_TITLE,
            font=("Microsoft YaHei UI", 16, "bold"),
        )
        title_label.pack(side=tk.LEFT)

        self.banner_label = tk.Label(
            header_frame,
            textvariable=self.banner_text_var,
            font=("Microsoft YaHei UI", 10, "bold"),
            bg="#E8F1FA",
            fg="#155799",
            padx=12,
            pady=6,
            relief=tk.FLAT,
        )
        self.banner_label.pack(side=tk.RIGHT)

        # 设置栏
        settings_frame = ttk.LabelFrame(main_frame, text="校园网认证跳转设置", padding=(10, 8))
        settings_frame.pack(fill=tk.X, pady=(0, 10))

        self.auto_open_chk = ttk.Checkbutton(
            settings_frame,
            text="检测到未认证时自动打开浏览器认证页",
            variable=self.auto_open_var,
            command=self._save_config,
        )
        self.auto_open_chk.pack(side=tk.LEFT, padx=(0, 16))

        ttk.Label(settings_frame, text="备用认证地址(可选):").pack(side=tk.LEFT, padx=(0, 6))
        self.fallback_entry = ttk.Entry(settings_frame, textvariable=self.fallback_portal_var, width=32)
        self.fallback_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.fallback_entry.bind("<FocusOut>", lambda _e: self._save_config())

        # 检测项列表 Treeview
        tree_frame = ttk.Frame(main_frame)
        tree_frame.pack(fill=tk.BOTH, expand=False, pady=(0, 10))

        columns = ("item", "status", "detail")
        self.tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            height=len(DIAGNOSTIC_ITEMS),
            selectmode="browse",
        )
        self.tree.heading("item", text="检测项")
        self.tree.heading("status", text="状态")
        self.tree.heading("detail", text="诊断详情")

        self.tree.column("item", width=210, minwidth=170, stretch=False)
        self.tree.column("status", width=110, minwidth=90, anchor=tk.CENTER, stretch=False)
        self.tree.column("detail", width=480, minwidth=250, stretch=True)

        self.tree.tag_configure("ok", foreground="#1B7F37")
        self.tree.tag_configure("warn", foreground="#C06000")
        self.tree.tag_configure("error", foreground="#C62828")
        self.tree.tag_configure("running", foreground="#1565C0")
        self.tree.tag_configure("pending", foreground="#666666")

        for key, label in DIAGNOSTIC_ITEMS:
            self.tree.insert("", tk.END, iid=key, values=(label, "待检测", "等待开始..."), tags=("pending",))

        self.tree.pack(fill=tk.X, expand=False)

        # 操作按钮区
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=(0, 10))

        self.diag_btn = ttk.Button(btn_frame, text="开始诊断", command=self.start_diagnosis)
        self.diag_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.open_portal_btn = ttk.Button(btn_frame, text="打开认证页", command=self.open_portal_manual)
        self.open_portal_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.flush_dns_btn = ttk.Button(btn_frame, text="刷新 DNS", command=self.flush_dns_action)
        self.flush_dns_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.reset_ip_btn = ttk.Button(btn_frame, text="重置 IP", command=self.reset_ip_action)
        self.reset_ip_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.export_btn = ttk.Button(btn_frame, text="导出诊断报告", command=self.export_report)
        self.export_btn.pack(side=tk.RIGHT)

        # 详细日志框
        log_frame = ttk.LabelFrame(main_frame, text="诊断日志与排查建议", padding=6)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log_text = tk.Text(
            log_frame,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#FAFAFA",
            fg="#222222",
            relief=tk.FLAT,
            state=tk.DISABLED,
        )
        scrollbar = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    # ---------- 线程安全 UI 更新辅助方法 ----------

    def _set_banner(self, text: str, bg: str, fg: str):
        self.root.after(0, lambda: (
            self.banner_text_var.set(text),
            self.banner_label.configure(bg=bg, fg=fg),
        ))

    def _update_step(self, key: str, status_text: str, detail: str, tag: str):
        self.step_results[key] = (status_text, detail, tag)

        def _apply():
            label = dict(DIAGNOSTIC_ITEMS).get(key, key)
            self.tree.item(key, values=(label, status_text, detail), tags=(tag,))

        self.root.after(0, _apply)

    def _log(self, message: str):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}] {message}\n"

        def _append():
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.insert(tk.END, line)
            self.log_text.see(tk.END)
            self.log_text.configure(state=tk.DISABLED)

        self.root.after(0, _append)

    def _clear_log(self):
        def _clear():
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.delete("1.0", tk.END)
            self.log_text.configure(state=tk.DISABLED)

        self.root.after(0, _clear)

    def _set_buttons_state(self, busy: bool):
        def _apply():
            state = tk.DISABLED if busy else tk.NORMAL
            self.diag_btn.configure(state=state)
            self.flush_dns_btn.configure(state=state)
            self.reset_ip_btn.configure(state=state)
            if not busy:
                self.diag_btn.configure(text="重新诊断")

        self.root.after(0, _apply)

    # ---------- 主诊断流程 ----------

    def start_diagnosis(self):
        """启动 6 步离线+在线分层网络诊断。"""
        if self.is_running or self.is_action_busy:
            return
        self._save_config()
        self.is_running = True
        self.opened_portal_in_run = False
        self.step_results.clear()

        self._set_buttons_state(True)
        self._clear_log()
        self._set_banner("正在诊断网络，请稍候...", "#E8F1FA", "#155799")

        for key, _label in DIAGNOSTIC_ITEMS:
            self._update_step(key, "待检测", "排队等待中...", "pending")

        worker = threading.Thread(target=self._run_diagnosis_pipeline, daemon=True)
        worker.start()

    def _run_diagnosis_pipeline(self):
        """后台线程执行 6 步诊断逻辑。"""
        try:
            self._log("====== 开始执行校园网分层诊断（支持无网离线模式）======")

            # 第 1 步：网卡与物理/Wi-Fi 连接检查
            has_adapter, adapter_info = self._step_check_adapters()
            if not has_adapter:
                for k in ("ipconfig", "proxy", "gateway", "dns", "portal"):
                    self._update_step(k, "已跳过", "未检测到已连接的网卡，请先连接网线或 Wi-Fi", "warn")
                self._set_banner("网络异常：未连接任何网络", "#FDECEC", "#C62828")
                self._log("诊断建议：1) 检查笔记本 Wi-Fi 开关或是否误开了飞行模式；2) 检查网线是否插紧、水晶头指示灯是否亮；3) 检查设备管理器中网卡是否被禁用。")
                return

            # 第 2 步：IP 与网关配置检查
            ip_ok, ip_info = self._step_check_ipconfig()
            gateway = ip_info.get("gateway", "")
            has_apipa = ip_info.get("apipa", False)

            # 第 3 步：系统代理检查
            proxy_enabled, proxy_info = self._step_check_proxy()

            if not ip_ok:
                self._update_step("gateway", "已跳过", "未获取到有效 IP 或默认网关", "warn")
                self._update_step("dns", "已跳过", "未获取到有效 IP 配置", "warn")
                self._update_step("portal", "已跳过", "需先修复本机 IP 获取问题", "warn")
                self._set_banner("网络异常：IP 配置异常", "#FDECEC", "#C62828")
                if has_apipa:
                    self._log("诊断建议：检测到 169.254.x.x 自动私有地址，说明电脑向校园网 DHCP 服务器请求 IP 失败。请点击上方“重置 IP”，或检查网线/Wi-Fi连接是否稳定。")
                else:
                    self._log("诊断建议：未获取到有效 IPv4 地址或默认网关。请确认网卡设置为“自动获取 IP 地址”，或点击上方“重置 IP”重试。")
                return

            # 第 4 步：默认网关连通性检查
            self._step_check_gateway(gateway)

            # 第 5 步：DNS 解析检查
            dns_ok, dns_hijacked = self._step_check_dns(ip_info.get("dns", []))

            # 第 6 步：校园网认证 / 强制门户与外网连通性检测
            portal_state, portal_url = self._step_check_captive_portal(dns_ok, dns_hijacked, proxy_enabled, proxy_info)

            if portal_state == "need_auth":
                self._set_banner("检测到校园网未认证，请登录认证页", "#FFF4E5", "#C06000")
            elif portal_state == "online":
                if proxy_enabled:
                    self._set_banner("外网已连通（注意：系统代理已开启）", "#FFF4E5", "#C06000")
                else:
                    self._set_banner("网络正常，已连接互联网", "#E8F7EE", "#1B7F37")
            else:
                self._set_banner("网络异常：无法访问外网且未发现认证页", "#FDECEC", "#C62828")

            self._log("====== 本次诊断完成 ======")
        except Exception as exc:
            self._log(f"诊断过程出现未预期错误: {exc}")
            self._set_banner("诊断过程发生异常", "#FDECEC", "#C62828")
        finally:
            self.is_running = False
            self._set_buttons_state(False)

    # ---------- 各步骤具体实现 ----------

    def _step_check_adapters(self):
        self._update_step("adapter", "检测中...", "正在检查网卡及 Wi-Fi 状态", "running")
        self._log("[步骤 1/6] 检查网卡与物理/Wi-Fi连接...")

        rc, out, err = run_cmd(["netsh", "interface", "show", "interface"], timeout=6)
        connected_adapters = []
        if rc == 0 and out:
            for line in out.splitlines():
                line_s = line.strip()
                if not line_s or line_s.startswith("-"):
                    continue
                # 兼容中文 Windows（已连接）与英文 Windows（Connected）
                if re.search(r"(^|\s)(已连接|Connected)(\s|$)", line_s, re.IGNORECASE):
                    parts = re.split(r"\s{2,}", line_s)
                    name = parts[-1] if parts else line_s
                    connected_adapters.append(name)
        else:
            self._log(f"  netsh interface 执行异常: {err or '无输出'}")

        # 进一步查询 Wi-Fi 信息
        wifi_detail = ""
        rc_w, out_w, _ = run_cmd(["netsh", "wlan", "show", "interfaces"], timeout=6)
        if rc_w == 0 and out_w:
            ssid_m = re.search(r"^\s*SSID\s*:\s*(.+)$", out_w, re.MULTILINE | re.IGNORECASE)
            state_m = re.search(r"^\s*(?:状态|State)\s*:\s*(.+)$", out_w, re.MULTILINE | re.IGNORECASE)
            sig_m = re.search(r"^\s*(?:信号|Signal)\s*:\s*(.+)$", out_w, re.MULTILINE | re.IGNORECASE)
            if state_m and re.search(r"(已连接|connected)", state_m.group(1), re.IGNORECASE):
                ssid = ssid_m.group(1).strip() if ssid_m else "未知"
                sig = sig_m.group(1).strip() if sig_m else ""
                wifi_detail = f"Wi-Fi: {ssid}" + (f" ({sig})" if sig else "")

        if not connected_adapters and not wifi_detail:
            self._update_step("adapter", "异常", "未检测到已连接的以太网或 Wi-Fi 网卡", "error")
            self._log("  结果：未检测到处于“已连接”状态的网卡。")
            return False, {}

        summary = "、".join(connected_adapters) if connected_adapters else "无线网卡"
        if wifi_detail:
            summary = f"{summary} | {wifi_detail}"
        self._update_step("adapter", "正常", summary, "ok")
        self._log(f"  结果：已连接网卡 -> {summary}")
        return True, {"adapters": connected_adapters, "wifi": wifi_detail}

    def _step_check_ipconfig(self):
        self._update_step("ipconfig", "检测中...", "正在解析 IPv4、默认网关与 DNS 配置", "running")
        self._log("[步骤 2/6] 检查 IP 与网关配置...")

        rc, out, err = run_cmd(["ipconfig", "/all"], timeout=6)
        if rc != 0 or not out:
            self._update_step("ipconfig", "异常", f"无法获取 IP 配置: {err}", "error")
            self._log(f"  ipconfig /all 执行失败: {err}")
            return False, {}

        blocks = re.split(r"\r?\n(?=\S)", out)
        candidates = []

        for block in blocks:
            if "127.0.0.1" in block:
                continue
            # 提取 IPv4（兼容中英文及“(首选)/(Preferred)”后缀）
            ipv4_list = re.findall(
                r"(?:IPv4\s*地址|IPv4\s*Address)[^:\r\n]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
                block,
                re.IGNORECASE,
            )
            if not ipv4_list:
                continue

            # 提取默认网关（可能跨多行，兼容 IPv6 与 IPv4 混排；续行通常有大量前导空格）
            gw_match = re.search(
                r"(?:默认网关|Default\s*Gateway)[^:\r\n]*:\s*([^\r\n]*(?:\r?\n\s{10,}\S[^\r\n]*)*)",
                block,
                re.IGNORECASE,
            )
            gateways = re.findall(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", gw_match.group(1)) if gw_match else []

            # 提取 DNS 服务器（可能跨多行，兼容 IPv6 与 IPv4 混排；续行通常有大量前导空格）
            dns_match = re.search(
                r"(?:DNS\s*服务器|DNS\s*Servers)[^:\r\n]*:\s*([^\r\n]*(?:\r?\n\s{10,}\S[^\r\n]*)*)",
                block,
                re.IGNORECASE,
            )
            dns_servers = re.findall(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", dns_match.group(1)) if dns_match else []

            header = block.splitlines()[0].strip().rstrip(":")
            candidates.append({
                "adapter": header,
                "ipv4": ipv4_list[0],
                "gateway": gateways[0] if gateways else "",
                "dns": dns_servers,
            })

        if not candidates:
            self._update_step("ipconfig", "异常", "未获取到任何有效 IPv4 地址", "error")
            self._log("  结果：所有活动网卡均未分配到 IPv4 地址。")
            return False, {}

        # 优先选择有默认网关且非 169.254.x.x 的网卡
        chosen = None
        for item in candidates:
            if item["gateway"] and not item["ipv4"].startswith("169.254."):
                chosen = item
                break
        if chosen is None:
            chosen = candidates[0]

        ipv4 = chosen["ipv4"]
        gateway = chosen["gateway"]
        dns_list = chosen["dns"]
        dns_str = ", ".join(dns_list[:2]) if dns_list else "未配置"

        if ipv4.startswith("169.254."):
            detail = f"IP: {ipv4} (DHCP 获取失败/APIPA), 网关: {gateway or '无'}"
            self._update_step("ipconfig", "异常", detail, "error")
            self._log(f"  结果：{chosen['adapter']} 获取到 169.254.x.x 地址，DHCP 分配失败。")
            chosen["apipa"] = True
            return False, chosen

        if not gateway:
            detail = f"IP: {ipv4}, 缺少默认网关, DNS: {dns_str}"
            self._update_step("ipconfig", "异常", detail, "error")
            self._log(f"  结果：{chosen['adapter']} IP 为 {ipv4}，但未配置默认网关，无法访问外部网络。")
            chosen["apipa"] = False
            return False, chosen

        detail = f"IP: {ipv4} | 网关: {gateway} | DNS: {dns_str}"
        self._update_step("ipconfig", "正常", detail, "ok")
        self._log(f"  结果：[{chosen['adapter']}] {detail}")
        chosen["apipa"] = False
        return True, chosen

    def _step_check_proxy(self):
        self._update_step("proxy", "检测中...", "正在读取 Windows 系统代理配置", "running")
        self._log("[步骤 3/6] 检查系统代理设置...")

        if winreg is None:
            self._update_step("proxy", "正常", "非 Windows 注册表环境，跳过代理检查", "ok")
            return False, ""

        proxy_enable = 0
        proxy_server = ""
        auto_config = ""
        try:
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                try:
                    proxy_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except OSError:
                    proxy_enable = 0
                try:
                    proxy_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except OSError:
                    proxy_server = ""
                try:
                    auto_config, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                except OSError:
                    auto_config = ""
        except OSError as exc:
            self._update_step("proxy", "警告", f"读取系统代理失败: {exc}", "warn")
            self._log(f"  读取注册表代理项失败: {exc}")
            return False, ""

        if proxy_enable or auto_config:
            info_parts = []
            if proxy_enable and proxy_server:
                info_parts.append(f"代理服务器={proxy_server}")
            if auto_config:
                info_parts.append(f"PAC={auto_config}")
            info = "; ".join(info_parts) if info_parts else "已开启代理"
            self._update_step("proxy", "警告", f"已开启系统代理 ({info})，可能影响认证页弹出", "warn")
            self._log(f"  警告：检测到系统代理已开启 ({info})。校园网认证前建议先关闭代理/VPN，否则浏览器可能无法弹出登录页。")
            return True, info

        self._update_step("proxy", "正常", "未开启系统代理（直连模式）", "ok")
        self._log("  结果：系统未开启代理。")
        return False, ""

    def _step_check_gateway(self, gateway: str):
        self._update_step("gateway", "检测中...", f"正在 Ping 默认网关 {gateway}", "running")
        self._log(f"[步骤 4/6] 检测默认网关连通性 ({gateway})...")

        rc, out, _err = run_cmd(["ping", "-n", "2", "-w", "1000", gateway], timeout=6)
        if rc == 0 and ("TTL=" in out.upper()):
            lat_m = re.search(r"(?:时间|time)\s*[=<]\s*(\d+\s*ms)", out, re.IGNORECASE)
            lat = lat_m.group(1) if lat_m else "正常"
            self._update_step("gateway", "正常", f"网关 {gateway} 响应正常（延迟 {lat}）", "ok")
            self._log(f"  结果：默认网关 {gateway} 连通正常（{lat}）。")
            return True

        self._update_step("gateway", "警告", f"网关 {gateway} 未响应 Ping（可能开启了禁 Ping，继续检测）", "warn")
        self._log(f"  注意：网关 {gateway} 未响应 ICMP Ping，部分校园网网关禁止 Ping，将继续执行后续检测。")
        return False

    def _step_check_dns(self, configured_dns):
        self._update_step("dns", "检测中...", "正在测试域名解析状态", "running")
        self._log("[步骤 5/6] 检查 DNS 域名解析...")

        test_domains = ["www.msftconnecttest.com", "www.baidu.com"]
        resolved_map = {}
        hijacked = False

        for domain in test_domains:
            try:
                infos = socket.getaddrinfo(domain, 80, family=socket.AF_INET, type=socket.SOCK_STREAM)
                ips = sorted({info[4][0] for info in infos})
                if ips:
                    resolved_map[domain] = ips
                    for ip in ips:
                        if is_private_or_special_ip(ip):
                            hijacked = True
            except socket.gaierror as exc:
                self._log(f"  解析 {domain} 失败: {exc}")

        if not resolved_map:
            dns_tip = ", ".join(configured_dns[:2]) if configured_dns else "自动"
            self._update_step("dns", "异常", f"域名解析全部失败（当前 DNS: {dns_tip}）", "error")
            self._log("  结果：DNS 解析失败。若处于校园网未认证状态，部分学校未认证前会屏蔽 DNS，将继续尝试探测认证页。")
            return False, False

        summary = "; ".join(f"{d} -> {ips[0]}" for d, ips in resolved_map.items())
        if hijacked:
            self._update_step("dns", "警告", f"解析到内网 IP（疑似校园网未认证劫持）: {summary}", "warn")
            self._log(f"  注意：域名解析返回了内网/保留 IP（{summary}），这是校园网强制跳转认证页的常见现象。")
            return True, True

        self._update_step("dns", "正常", summary, "ok")
        self._log(f"  结果：DNS 解析正常（{summary}）。")
        return True, False

    def _step_check_captive_portal(self, dns_ok: bool, dns_hijacked: bool, proxy_enabled: bool, proxy_info: str):
        self._update_step("portal", "检测中...", "正在探测校园网认证状态与外网连通性", "running")
        self._log("[步骤 6/6] 执行校园网强制门户（Captive Portal）与外网检测...")

        # 使用直连（忽略系统代理）+ 禁止自动重定向，精准抓出校园网 302 或劫持页面
        opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.ProxyHandler({}))
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CampusNetDiag/1.0",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        }

        fallback_url = self.fallback_portal_var.get().strip()
        detected_portal_url = ""
        probe_passed = False
        passed_probe_name = ""
        last_error = ""

        for probe in CAPTIVE_PROBES:
            url = probe["url"]
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with opener.open(req, timeout=3.5) as resp:
                    code = resp.getcode()
                    raw_body = resp.read(16384)
                    body_text = decode_bytes(raw_body).strip()

                    # 判断是否完全符合预期外网响应
                    mode = probe["mode"]
                    matched = False
                    if mode == "exact":
                        matched = (code == probe["expected_code"] and body_text == probe["expected_body"])
                    elif mode == "status":
                        matched = (code == probe["expected_code"])
                    elif mode == "contains":
                        matched = (code == probe["expected_code"] and probe["expected_body"] in body_text)

                    if matched:
                        probe_passed = True
                        passed_probe_name = probe["name"]
                        self._log(f"  探测 {probe['name']} 成功（HTTP {code}，符合外网特征）。")
                        break

                    # 返回了 200 但内容被替换，说明极可能是校园网未认证拦截页
                    extracted = extract_portal_url_from_html(body_text, url)
                    detected_portal_url = extracted or fallback_url or url
                    self._log(f"  探测 {probe['name']} 返回 HTTP {code}，但内容被校园网拦截！")
                    self._log(f"  识别到认证跳转地址: {detected_portal_url}")
                    break

            except urllib.error.HTTPError as err:
                if err.code in (301, 302, 303, 307, 308):
                    location = err.headers.get("Location", "").strip()
                    detected_portal_url = urllib.parse.urljoin(url, location) if location else (fallback_url or url)
                    self._log(f"  探测 {probe['name']} 捕获到 HTTP {err.code} 重定向！")
                    self._log(f"  识别到校园网认证页地址: {detected_portal_url}")
                    break
                last_error = f"HTTP {err.code}"
                self._log(f"  探测 {probe['name']} 返回异常状态: HTTP {err.code}")
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
                last_error = str(exc)
                self._log(f"  探测 {probe['name']} 失败: {exc}")

        # 如果捕获到强制门户认证页
        if detected_portal_url:
            self.last_portal_url = detected_portal_url
            self._update_step("portal", "未认证", f"需要校园网认证 -> {detected_portal_url}", "warn")

            if self.auto_open_var.get() and not self.opened_portal_in_run:
                self.opened_portal_in_run = True
                self._log(f"  已启用自动跳转，正在调用默认浏览器打开认证页: {detected_portal_url}")
                self.root.after(0, lambda u=detected_portal_url: self._open_url_in_browser(u))
            else:
                self._log("  提示：请点击“打开认证页”按钮前往浏览器完成校园网登录。")

            if proxy_enabled:
                self._log(f"  提醒：当前系统开启了代理（{proxy_info}），若浏览器打不开认证页，请先暂时关闭系统代理/VPN。")
            return "need_auth", detected_portal_url

        # 如果轻量 HTTP 探针全部通过，再做一次 HTTPS 实测并测延迟
        if probe_passed:
            https_ok, latency_ms, https_err = self._check_https_internet()
            if https_ok:
                detail = f"外网已连通（{passed_probe_name} 通过，HTTPS 延迟 {latency_ms} ms）"
                if proxy_enabled:
                    detail += " [注意: 系统代理已开启]"
                self._update_step("portal", "正常", detail, "ok")
                self._log(f"  结果：{detail}")
                return "online", ""
            else:
                detail = f"HTTP 探针通过但 HTTPS 访问失败（{https_err}），可能存在认证或代理拦截"
                self._update_step("portal", "警告", detail, "warn")
                self._log(f"  注意：{detail}")
                if fallback_url:
                    self.last_portal_url = fallback_url
                return "offline", ""

        # 所有探针均失败，且未直接收到 HTTP 跳转
        if dns_hijacked:
            target = fallback_url or "http://www.msftconnecttest.com/redirect"
            self.last_portal_url = target
            self._update_step("portal", "疑似未认证", f"DNS 已劫持但未拿到跳转头，可尝试打开: {target}", "warn")
            self._log(f"  注意：DNS 解析到了内网地址，极可能是校园网未认证。建议点击“打开认证页”尝试打开 {target}。")
            if self.auto_open_var.get() and not self.opened_portal_in_run:
                self.opened_portal_in_run = True
                self.root.after(0, lambda u=target: self._open_url_in_browser(u))
            return "need_auth", target

        if not dns_ok and fallback_url:
            self.last_portal_url = fallback_url

        err_tip = f"外网探测失败（{last_error or '连接超时'}）"
        self._update_step("portal", "异常", err_tip, "error")
        self._log(f"  结果：{err_tip}")
        self._log("  排查建议：1) 若在校园网环境下未弹出认证页，可在上方填入学校认证页 IP/网址后点击“打开认证页”；2) 尝试点击“刷新 DNS”或“重置 IP”；3) 确认是否开启了 VPN/代理软件导致断网。")
        return "offline", ""

    def _check_https_internet(self):
        """使用直连访问 HTTPS 网站确认完整外网能力与延迟。"""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            "https://www.baidu.com",
            headers={"User-Agent": "Mozilla/5.0 CampusNetDiag/1.0"},
            method="GET",
        )
        t0 = time.perf_counter()
        try:
            with opener.open(req, timeout=4.0) as resp:
                ms = int((time.perf_counter() - t0) * 1000)
                return (200 <= resp.getcode() < 400), ms, ""
        except Exception as exc:
            return False, 0, str(exc)

    # ---------- 交互操作按钮 ----------

    def _open_url_in_browser(self, url: str):
        try:
            webbrowser.open(url)
        except Exception as exc:
            messagebox.showerror(APP_TITLE, f"无法打开默认浏览器：\n{exc}")

    def open_portal_manual(self):
        """手动打开检测到的校园网认证页或备用认证页。"""
        self._save_config()
        target = self.last_portal_url or self.fallback_portal_var.get().strip() or "http://www.msftconnecttest.com/redirect"
        self._log(f"手动打开认证页: {target}")
        self._open_url_in_browser(target)

    def flush_dns_action(self):
        """一键刷新本地 DNS 缓存。"""
        if self.is_running or self.is_action_busy:
            return
        self.is_action_busy = True
        self._set_buttons_state(True)
        self._log("正在执行刷新 DNS 缓存 (ipconfig /flushdns)...")

        def _worker():
            try:
                rc, out, err = run_cmd(["ipconfig", "/flushdns"], timeout=8)
                msg = out or err or "执行完成"
                self._log(f"刷新 DNS 结果 (code={rc}): {msg}")
                self.root.after(0, lambda: messagebox.showinfo(APP_TITLE, f"DNS 缓存刷新完成：\n{msg}"))
            finally:
                self.is_action_busy = False
                self._set_buttons_state(False)

        threading.Thread(target=_worker, daemon=True).start()

    def reset_ip_action(self):
        """一键释放并重新获取 DHCP IP。"""
        if self.is_running or self.is_action_busy:
            return
        self.is_action_busy = True
        self._set_buttons_state(True)
        self._log("正在执行重置 IP（ipconfig /release -> ipconfig /renew），可能需要几秒钟...")

        def _worker():
            try:
                rc1, out1, err1 = run_cmd(["ipconfig", "/release"], timeout=12)
                self._log(f"ipconfig /release (code={rc1}): {out1 or err1 or '完成'}")
                rc2, out2, err2 = run_cmd(["ipconfig", "/renew"], timeout=20)
                msg = out2 or err2 or "完成"
                self._log(f"ipconfig /renew (code={rc2}): {msg}")
                self.root.after(0, lambda: messagebox.showinfo(APP_TITLE, "IP 重置命令已执行，建议点击“重新诊断”确认状态。"))
            finally:
                self.is_action_busy = False
                self._set_buttons_state(False)

        threading.Thread(target=_worker, daemon=True).start()

    def export_report(self):
        """导出诊断报告为 TXT 文件。"""
        default_name = f"网络诊断报告_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        file_path = filedialog.asksaveasfilename(
            title="导出诊断报告",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
        )
        if not file_path:
            return

        lines = [
            f"=== {APP_TITLE} 诊断报告 ===",
            f"生成时间: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"总体状态: {self.banner_text_var.get()}",
            "",
            "--- 检测项汇总 ---",
        ]
        for key, label in DIAGNOSTIC_ITEMS:
            status, detail, _tag = self.step_results.get(key, ("未检测", "", "pending"))
            lines.append(f"{label}: [{status}] {detail}")

        lines.extend([
            "",
            "--- 详细诊断日志 ---",
            self.log_text.get("1.0", tk.END).strip(),
            "",
        ])

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            messagebox.showinfo(APP_TITLE, f"诊断报告已保存至：\n{file_path}")
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"保存失败：\n{exc}")


def main():
    # 开启 Windows 高 DPI 清晰显示支持
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    root = tk.Tk()
    NetworkDiagnosticApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
