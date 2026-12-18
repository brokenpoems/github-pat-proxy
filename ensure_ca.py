r"""
确保 mitmproxy CA 证书存在，且主体固定为：
    O=github-pat-proxy, CN=mitmproxy-github-pat-proxy

mitmproxy 只在证书缺失时自动生成默认主体（O=mitmproxy, CN=mitmproxy），
因此这里在启动前用 mitmproxy 自带逻辑预生成自定义主体的 CA。
证书已存在时不做任何修改（避免破坏已安装到系统信任区的证书）。

用法：
    .\.venv\Scripts\python.exe ensure_ca.py
"""

from __future__ import annotations

from pathlib import Path

from mitmproxy.certs import CertStore

ROOT = Path(__file__).resolve().parent
CERT_DIR = ROOT / "certs"
ORGANIZATION = "github-pat-proxy"
COMMON_NAME = "mitmproxy-github-pat-proxy"
KEY_SIZE = 2048


def ensure_ca() -> bool:
    """证书缺失时生成自定义 CA，返回是否新建。"""
    if (CERT_DIR / "mitmproxy-ca.pem").exists():
        return False
    CertStore.create_store(
        CERT_DIR,
        "mitmproxy",
        KEY_SIZE,
        organization=ORGANIZATION,
        cn=COMMON_NAME,
    )
    return True


if __name__ == "__main__":
    created = ensure_ca()
    state = "已生成" if created else "已存在，保持不变"
    print(f"[*] CA 证书{state}：{CERT_DIR / 'mitmproxy-ca-cert.cer'}")
