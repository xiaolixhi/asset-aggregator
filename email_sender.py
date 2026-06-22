"""
邮件发送模块
支持国内主流邮箱：QQ邮箱、163邮箱、126邮箱、阿里邮箱等
"""

import smtplib
import json
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

# 邮箱配置
EMAIL_CONFIG_FILE = "email_config.json"

# SMTP 服务器配置
SMTP_CONFIGS = {
    "qq.com": {"server": "smtp.qq.com", "port": 465, "ssl": True},
    "163.com": {"server": "smtp.163.com", "port": 465, "ssl": True},
    "126.com": {"server": "smtp.126.com", "port": 465, "ssl": True},
    "aliyun.com": {"server": "smtp.aliyun.com", "port": 465, "ssl": True},
    "gmail.com": {"server": "smtp.gmail.com", "port": 587, "ssl": False},
    "outlook.com": {"server": "smtp.office365.com", "port": 587, "ssl": False},
}


def load_email_config():
    """加载邮件配置"""
    if os.path.exists(EMAIL_CONFIG_FILE):
        with open(EMAIL_CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "enabled": False,
        "smtp_server": "",
        "smtp_port": 465,
        "smtp_username": "",
        "smtp_password": "",
        "use_ssl": True,
        "sender_name": "资产聚合平台",
        "recipients": []
    }


def save_email_config(config):
    """保存邮件配置"""
    with open(EMAIL_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)


def detect_smtp_config(email):
    """根据邮箱地址自动检测 SMTP 配置"""
    domain = email.split("@")[-1].lower()
    if domain in SMTP_CONFIGS:
        return SMTP_CONFIGS[domain]
    return None


def send_email(subject, content, content_type="html"):
    """发送邮件"""
    config = load_email_config()

    if not config.get("enabled"):
        return {"success": False, "error": "邮件功能未启用"}

    if not config.get("recipients"):
        return {"success": False, "error": "没有收件人"}

    smtp_server = config.get("smtp_server")
    smtp_port = config.get("smtp_port", 465)
    smtp_username = config.get("smtp_username")
    smtp_password = config.get("smtp_password")
    use_ssl = config.get("use_ssl", True)
    sender_name = config.get("sender_name", "资产聚合平台")

    if not all([smtp_server, smtp_username, smtp_password]):
        return {"success": False, "error": "邮件配置不完整"}

    try:
        # 创建邮件
        msg = MIMEMultipart()

        # 163/126 邮箱要求发件人地址必须是登录邮箱，不支持自定义发件人名称
        if "163.com" in smtp_username or "126.com" in smtp_username:
            msg["From"] = smtp_username
        else:
            msg["From"] = f"{sender_name} <{smtp_username}>"

        msg["To"] = ", ".join(config["recipients"])
        msg["Subject"] = subject

        # 添加邮件内容
        if content_type == "html":
            msg.attach(MIMEText(content, "html", "utf-8"))
        else:
            msg.attach(MIMEText(content, "plain", "utf-8"))

        # 连接 SMTP 服务器
        if use_ssl:
            server = smtplib.SMTP_SSL(smtp_server, smtp_port)
        else:
            server = smtplib.SMTP(smtp_server, smtp_port)
            server.starttls()

        # 登录
        server.login(smtp_username, smtp_password)

        # 发送邮件
        server.sendmail(smtp_username, config["recipients"], msg.as_string())
        server.quit()

        return {"success": True, "message": "邮件发送成功"}
    except smtplib.SMTPAuthenticationError:
        return {"success": False, "error": "邮箱认证失败，请检查用户名和密码"}
    except smtplib.SMTPException as e:
        return {"success": False, "error": f"SMTP 错误: {str(e)}"}
    except Exception as e:
        return {"success": False, "error": f"发送失败: {str(e)}"}


def send_asset_change_notification(change_type, details):
    """发送资产变更通知"""
    config = load_email_config()

    if not config.get("enabled") or not config.get("recipients"):
        return

    # 构建邮件内容
    subject = f"[资产聚合平台] 资产变更通知 - {change_type}"

    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
            .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
            .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px 10px 0 0; }}
            .content {{ background: #f9f9f9; padding: 20px; border: 1px solid #ddd; border-top: none; }}
            .footer {{ background: #f1f1f1; padding: 10px; border: 1px solid #ddd; border-top: none; border-radius: 0 0 10px 10px; font-size: 12px; color: #666; }}
            table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
            th, td {{ padding: 8px; text-align: left; border-bottom: 1px solid #ddd; }}
            th {{ background-color: #667eea; color: white; }}
            .highlight {{ background-color: #fff3cd; padding: 10px; border-radius: 5px; margin: 10px 0; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>资产变更通知</h2>
            </div>
            <div class="content">
                <p><strong>变更类型：</strong>{change_type}</p>
                <p><strong>变更时间：</strong>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

                <div class="highlight">
                    <strong>变更详情：</strong>
                    <pre>{details}</pre>
                </div>
            </div>
            <div class="footer">
                <p>此邮件由资产聚合平台自动发送，请勿回复。</p>
            </div>
        </div>
    </body>
    </html>
    """

    return send_email(subject, html_content, "html")


def test_email_config():
    """测试邮件配置"""
    config = load_email_config()

    if not config.get("enabled"):
        return {"success": False, "error": "邮件功能未启用"}

    if not config.get("recipients"):
        return {"success": False, "error": "没有收件人"}

    # 发送测试邮件
    subject = "[资产聚合平台] 邮件配置测试"
    content = """
    <html>
    <body>
        <h2>邮件配置测试</h2>
        <p>如果您收到此邮件，说明邮件配置正确。</p>
        <p>发送时间：{}</p>
    </body>
    </html>
    """.format(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))

    result = send_email(subject, content, "html")
    return result
