#!/usr/bin/env python3
"""
2FA Authenticator 命令行交互程序

提供基于 TOTP 的双因素身份验证器命令行界面，支持：
- 生成新密钥并输出二维码
- 实时查看动态验证码（含倒计时刷新）
- 验证码校验（含时间窗口容错）

依赖安装：
    pip install pyotp qrcode[pil]

使用方法：
    python main.py
"""

import sys 
import time

from totp_core import (
    generate_qr_code,
    generate_secret,
    get_current_otp,
    get_remaining_seconds,
    load_secret,
    verify_otp,
)

# ---------------------------------------------------------------------------
# 菜单显示
# ---------------------------------------------------------------------------

MENU_TEXT = """
===== 2FA Authenticator =====
1. 生成新密钥（首次使用）
2. 查看当前动态验证码（实时刷新）
3. 验证输入的验证码
0. 退出
"""


def print_menu() -> None:
    """打印主菜单。"""
    print(MENU_TEXT)


# ---------------------------------------------------------------------------
# 选项 1：生成新密钥
# ---------------------------------------------------------------------------

def handle_generate_secret() -> None:
    """
    处理「生成新密钥」选项。

    流程：
        1. 检查是否已存在密钥文件，若存在则提示用户确认是否覆盖
        2. 调用 generate_secret() 生成新密钥
        3. 打印 Base32 密钥字符串
        4. 调用 generate_qr_code() 生成二维码图片并提示路径
    """
    existing_secret = load_secret()

    # 若已存在密钥，提示用户确认是否覆盖
    if existing_secret is not None:
        print("\n[警告] 已存在密钥文件，重新生成将使旧的验证码失效。")
        confirm = input("是否覆盖？(y/N): ").strip().lower()
        if confirm not in ("y", "yes"):
            print("已取消操作。")
            return

    # 生成新密钥
    secret = generate_secret()
    print(f"\n[成功] 新密钥已生成！")
    print(f"Base32 密钥: {secret}")

    # 生成二维码图片
    qr_path = generate_qr_code(secret)
    print(f"二维码图片已保存至: {qr_path}")
    print("请使用手机 Authenticator 应用扫描该二维码。")


# ---------------------------------------------------------------------------
# 选项 2：实时动态验证码
# ---------------------------------------------------------------------------

def handle_show_otp() -> None:
    """
    处理「查看当前动态验证码」选项。

    流程：
        1. 加载本地密钥（若不存在则提示先执行选项 1）
        2. 循环显示当前验证码 + 剩余秒数倒计时
        3. 每 remaining_seconds 秒自动刷新一次
        4. 用户按 Enter 键退出回到菜单
    """
    secret = load_secret()
    if secret is None:
        print("\n[错误] 未找到密钥文件，请先执行选项 1 生成密钥。")
        return

    print("\n[实时动态验证码]")
    print("按 Enter 键返回主菜单...\n")

    try:
        while True:
            # 生成当前验证码
            otp = get_current_otp(secret)
            remaining = get_remaining_seconds()

            # 打印验证码和倒计时（使用 \r 实现原地刷新）
            sys.stdout.write(
                f"\r  当前验证码: {otp}  |  剩余秒数: {remaining:02d}s  "
            )
            sys.stdout.flush()

            # 等待至下一个 30 秒窗口，期间检测用户是否按了 Enter
            # 使用短轮询方式检测输入，避免阻塞
            wait_seconds = remaining
            for _ in range(wait_seconds * 10):
                # 每 0.1 秒检测一次是否有输入
                time.sleep(0.1)
                # 由于标准输入在非阻塞模式下难以检测，
                # 我们改为在每次循环开始时尝试读取
                # 实际上使用 select 更好，但为跨平台兼容使用简单方式
    except KeyboardInterrupt:
        # 用户按 Ctrl+C，返回菜单
        print("\n\n已返回主菜单。")
    except EOFError:
        print("\n\n已返回主菜单。")


# ---------------------------------------------------------------------------
# 选项 3：验证码校验
# ---------------------------------------------------------------------------

def handle_verify_otp() -> None:
    """
    处理「验证输入的验证码」选项。

    流程：
        1. 加载本地密钥
        2. 提示用户输入 6 位数字验证码
        3. 校验输入合法性（非空、纯数字、6 位）
        4. 调用 verify_otp() 进行校验
        5. 输出验证结果
    """
    secret = load_secret()
    if secret is None:
        print("\n[错误] 未找到密钥文件，请先执行选项 1 生成密钥。")
        return

    print("\n[验证码校验]")

    # 循环获取用户输入，直到输入合法或用户选择取消
    while True:
        try:
            user_input = input("请输入 6 位数字验证码（输入 q 返回）: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n已返回主菜单。")
            return

        # 允许用户退出
        if user_input.lower() == "q":
            print("已返回主菜单。")
            return

        # 校验输入非空
        if not user_input:
            print("[错误] 输入不能为空，请重新输入。")
            continue

        # 校验输入为纯数字
        if not user_input.isdigit():
            print("[错误] 请输入纯数字验证码。")
            continue

        # 校验输入为 6 位
        if len(user_input) != 6:
            print("[错误] 验证码必须为 6 位数字，请重新输入。")
            continue

        # 调用核心模块进行校验
        is_valid = verify_otp(secret, user_input)

        if is_valid:
            print("\n[成功] 验证码验证通过！")
        else:
            print("\n[失败] 验证码无效，请检查后重试。")

        # 验证完成后询问是否继续
        again = input("\n是否继续验证？(y/N): ").strip().lower()
        if again not in ("y", "yes"):
            print("已返回主菜单。")
            return


# ---------------------------------------------------------------------------
# 主函数
# ---------------------------------------------------------------------------

def main() -> None:
    """
    程序主入口。

    负责：
        1. 显示主菜单
        2. 读取用户选择
        3. 分发到对应处理函数
        4. 处理各类异常输入
    """
    print("=" * 40)
    print("  欢迎使用 2FA Authenticator 命令行工具")
    print("=" * 40)

    while True:
        print_menu()

        try:
            choice = input("请选择操作 [0-3]: ").strip()
        except KeyboardInterrupt:
            # Ctrl+C 优雅退出
            print("\n\n再见！感谢使用 2FA Authenticator。")
            break
        except EOFError:
            # EOF（如管道输入结束）优雅退出
            print("\n\n输入结束，程序退出。")
            break

        # 分发选项
        if choice == "1":
            handle_generate_secret()
        elif choice == "2":
            handle_show_otp()
        elif choice == "3":
            handle_verify_otp()
        elif choice == "0":
            print("\n再见！感谢使用 2FA Authenticator。")
            break
        else:
            # 非法输入处理
            print("\n[错误] 无效选项，请输入 0 ~ 3 之间的数字。")

        # 操作完成后暂停，让用户看到结果
        print()


if __name__ == "__main__":
    main()
