"""轻量本地离线识图工具（基于 Windows 10/11 原生 WinRT OCR，零第三方依赖）。

用于在用户仅在截图中给出环境 IP/端口或 SSH 凭据、未在纯文本中重复填写时，
后台自动从企微附带截图中提取关键连接信息；若未识别到或运行在非 Windows 平台，
则静默返回空结果，交由具备视觉能力的大模型后端继续通过 `read_file` 看图识别。
"""

from __future__ import annotations

import logging
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

# 匹配 IPv4 或 IPv4:Port（允许 OCR 把冒号识别成全角冒号或空格附近）
_OCR_IP_PORT_RE = re.compile(
    r"(?<!\d)((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?:\s*[:：]\s*(\d{2,5}))?(?!\d)"
)
_IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "255.255.255.0"}

# Windows 原生 WinRT OCR PowerShell 脚本（支持多图批量识别，单次启动开销 < 0.5s）
_WINRT_OCR_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$rawPaths = $env:OPS_BOT_OCR_PATHS
if (-not $rawPaths) { exit 0 }
$Paths = $rawPaths -split "`n" | Where-Object { $_.Trim() -ne '' }
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await-WinRT($op, $resultType) {
    $task = $asTaskGeneric.MakeGenericMethod($resultType).Invoke($null, @($op))
    $task.Wait(-1) | Out-Null
    return $task.Result
}

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) {
    $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
    if ($langs.Count -gt 0) {
        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langs[0])
    }
}
if ($null -eq $engine) { exit 0 }

foreach ($p in $Paths) {
    $p = $p.Trim()
    if (-not (Test-Path -LiteralPath $p)) { continue }
    try {
        $full = (Resolve-Path -LiteralPath $p).Path
        $file = Await-WinRT ([Windows.Storage.StorageFile]::GetFileFromPathAsync($full)) ([Windows.Storage.StorageFile])
        $stream = Await-WinRT ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $decoder = Await-WinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bmp = Await-WinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $res = Await-WinRT ($engine.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
        if ($res -and $res.Text) {
            Write-Output $res.Text
            Write-Output "---IMG_SEP---"
        }
        $stream.Dispose()
    } catch {
        # 单张失败静默跳过
    }
}
"""


@dataclass
class ImageExtractResult:
    endpoint: str = ""
    all_endpoints: list[str] = field(default_factory=list)
    raw_text: str = ""


def _pick_best_endpoints(text: str) -> list[str]:
    """从 OCR 文本中筛选有效 IP / IP:Port，优先保留带有效端口的入口地址。"""
    with_port: list[str] = []
    without_port: list[str] = []
    for m in _OCR_IP_PORT_RE.finditer(text or ""):
        ip = m.group(1)
        port = m.group(2) or ""
        if ip in _IGNORED_IPS or ip.startswith("255.") or ip.startswith("0."):
            continue
        if port:
            p_num = int(port)
            if 1 <= p_num <= 65535:
                ep = f"{ip}:{p_num}"
                if ep not in with_port:
                    with_port.append(ep)
                continue
        if ip not in without_port:
            without_port.append(ip)
    # 若某个 IP 已有带端口版本，不再重复追加纯 IP
    with_port_ips = {ep.split(":", 1)[0] for ep in with_port}
    merged = list(with_port) + [ip for ip in without_port if ip not in with_port_ips]
    return merged


def ocr_images_winrt(image_paths: list[str], timeout_sec: float = 8.0) -> str:
    """调用 Windows 原生 WinRT OCR 离线识别多张图片文字。"""
    if sys.platform != "win32" or not image_paths:
        return ""
    valid_paths = [str(Path(p)) for p in image_paths if p and Path(p).exists()]
    if not valid_paths:
        return ""

    import os

    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        _WINRT_OCR_PS,
    ]
    child_env = os.environ.copy()
    child_env["OPS_BOT_OCR_PATHS"] = "\n".join(valid_paths[:4])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            env=child_env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            logger.debug("WinRT OCR 非零退出(%s): %s", proc.returncode, (proc.stderr or "")[:200])
            return ""
        return (proc.stdout or "").strip()
    except Exception as exc:
        logger.debug("WinRT OCR 调用跳过: %s", exc)
        return ""


def extract_env_from_images(image_paths: list[str], timeout_sec: float = 8.0) -> ImageExtractResult:
    """从附带截图中自动提取环境 IP / IP:Port 与 OCR 文本摘要。"""
    raw = ocr_images_winrt(image_paths, timeout_sec=timeout_sec)
    if not raw:
        return ImageExtractResult()
    endpoints = _pick_best_endpoints(raw)
    return ImageExtractResult(
        endpoint=endpoints[0] if endpoints else "",
        all_endpoints=endpoints,
        raw_text=raw,
    )
