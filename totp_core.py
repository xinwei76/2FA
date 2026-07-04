"""
TOTP 核心逻辑模块

提供 TOTP（基于时间的一次性密码）的核心功能，包括：
- 密钥生成与持久化存储
- 二维码生成（供手机 Authenticator 扫描）
- 动态验证码生成
- 验证码校验（含时间窗口容错）

依赖安装：
    pip install pyotp qrcode[pil]
"""

import os
import re
import stat
import time
from pathlib import Path
from typing import Optional

import pyotp
import qrcode

# ---------------------------------------------------------------------------
# 常量定义
# ---------------------------------------------------------------------------

# 密钥存储文件名（隐藏文件）
SECRET_FILE: str = ".totp_secret"

# TOTP 时间步长（秒）
TOTP_INTERVAL: int = 30

# 验证码位数
TOTP_DIGITS: int = 6

# 前后容错窗口（1 x 30s = 30 秒，共覆盖 90 秒窗口）
WINDOW_SIZE: int = 1

# 二维码图片输出文件名
QR_CODE_FILE: str = "qr_code.png"

# Base32 合法字符正则（A-Z, 2-7, 可能含 = 填充）
_BASE32_PATTERN = re.compile(r'^[A-Z2-7]+=*$', re.IGNORECASE)


# ---------------------------------------------------------------------------
# 密钥管理
# ---------------------------------------------------------------------------

def generate_secret() -> str:
    """
    生成一个随机的 Base32 格式 TOTP 密钥，并安全地写入本地文件。

    流程：
        1. 调用 pyotp.random_base32() 生成随机密钥
        2. 将密钥写入 SECRET_FILE
        3. 设置文件权限为 0o600（仅属主可读写）

    Returns:
        str: 生成的 Base32 格式密钥字符串
    """
    # 生成随机 Base32 密钥
    secret: str = pyotp.random_base32()

    # 获取密钥文件的绝对路径
    secret_path = Path(SECRET_FILE).resolve()

    # 写入密钥文件
    secret_path.write_text(secret, encoding="utf-8")

    # 设置文件权限为仅属主可读写（安全约束）
    os.chmod(secret_path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600

    return secret


def load_secret() -> Optional[str]:
    """
    从本地隐藏文件 .totp_secret 中读取 TOTP 密钥。

    流程：
        1. 检查文件是否存在
        2. 读取文件内容并去除首尾空白
        3. 校验内容是否为合法的 Base32 格式

    Returns:
        str | None: 密钥字符串；若文件不存在、为空或格式非法则返回 None
    """
    secret_path = Path(SECRET_FILE).resolve()

    # 文件不存在时返回 None
    if not secret_path.exists():
        return None

    # 读取并清理内容
    content = secret_path.read_text(encoding="utf-8").strip()

    # 空文件视为无效
    if not content:
        return None

    # 校验是否为合法 Base32 格式
    if not _BASE32_PATTERN.match(content):
        return None

    return content


# ---------------------------------------------------------------------------
# 二维码生成
# ---------------------------------------------------------------------------

def generate_qr_code(
    secret: str,
    issuer: str = "2FA-CLI",
    account: str = "user@example.com",
) -> str:
    """
    根据 TOTP 密钥生成二维码图片，供手机 Authenticator 应用扫描。

    流程：
        1. 使用 pyotp.TOTP 构造 provisioning URI
        2. 利用 qrcode 库将 URI 渲染为二维码图片
        3. 保存为 PNG 文件

    Args:
        secret: Base32 格式的 TOTP 密钥
        issuer: 发行方名称（显示在 Authenticator 中）
        account: 账户标识（显示在 Authenticator 中）

    Returns:
        str: 生成的二维码图片文件路径
    """
    # 实例化 TOTP 对象
    totp = pyotp.TOTP(secret)

    # 生成 otpauth:// URI（手机 Authenticator 扫描此 URI 即可导入）
    uri = totp.provisioning_uri(name=account, issuer_name=issuer)

    # 创建二维码对象并填充数据
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)

    # 生成图片并保存
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(QR_CODE_FILE)

    return QR_CODE_FILE


# ---------------------------------------------------------------------------
# 验证码生成与校验
# ---------------------------------------------------------------------------

def get_current_otp(secret: str) -> str:
    """
    根据密钥生成当前的 6 位 TOTP 动态验证码。

    Args:
        secret: Base32 格式的 TOTP 密钥

    Returns:
        str: 当前 6 位动态验证码（纯数字字符串）
    """
    totp = pyotp.TOTP(secret)
    return totp.now()


def get_remaining_seconds() -> int:
    """
    计算当前时间距下一个 30 秒 TOTP 窗口的剩余秒数。

    用于倒计时刷新提示，让用户知道验证码何时过期。

    Returns:
        int: 剩余秒数（1 ~ 30）
    """
    return TOTP_INTERVAL - (int(time.time()) % TOTP_INTERVAL)


def verify_otp(secret: str, code: str) -> bool:
    """
    校验用户输入的 TOTP 验证码是否有效。

    使用 valid_window=1 参数，接受前后各 30 秒的验证码，
    即总共覆盖 90 秒的时间窗口（当前 ± 30 秒），以容忍轻微的时间偏差。

    Args:
        secret: Base32 格式的 TOTP 密钥
        code: 用户输入的 6 位验证码字符串

    Returns:
        bool: 验证码有效返回 True，否则返回 False
    """
    totp = pyotp.TOTP(secret)
    # valid_window=1：接受前后各一个时间步长（30 秒）的验证码
    return totp.verify(code, valid_window=WINDOW_SIZE)
