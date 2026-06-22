"""
定时任务调度器模块
每天定时执行资产测绘任务
"""

import json
import os
import time
import threading
from datetime import datetime, timedelta
from email_sender import load_email_config, send_email

# 配置文件路径
SCHEDULER_CONFIG_FILE = "scheduler_config.json"
SEARCH_HISTORY_FILE = "search_history.json"


def load_scheduler_config():
    """加载调度器配置"""
    if os.path.exists(SCHEDULER_CONFIG_FILE):
        with open(SCHEDULER_CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "enabled": True,
        "schedule_time": "08:00",
        "last_run": None,
        "next_run": None,
        "execution_history": []
    }


def save_scheduler_config(config):
    """保存调度器配置"""
    with open(SCHEDULER_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)


def load_search_history():
    """加载搜索历史"""
    if os.path.exists(SEARCH_HISTORY_FILE):
        with open(SEARCH_HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_search_history(history):
    """保存搜索历史"""
    with open(SEARCH_HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, ensure_ascii=False, indent=2)


def calculate_next_run(schedule_time):
    """计算下次执行时间"""
    now = datetime.now()
    hour, minute = map(int, schedule_time.split(":"))
    next_run = now.replace(hour=hour, minute=minute, second=0, microsecond=0)

    # 如果今天的时间已过，设置为明天
    if next_run <= now:
        next_run += timedelta(days=1)

    return next_run.isoformat()


def execute_scheduled_task(app):
    """执行定时任务 - 执行超级文件夹中的所有语句"""
    with app.app_context():
        try:
            print(f"[定时任务] 开始执行: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

            # 加载配置
            from app import load_queries, _search_fofa, _search_hunter, _search_quake, load_excluded
            from concurrent.futures import ThreadPoolExecutor, as_completed

            queries_data = load_queries()

            # 获取所有超级文件夹
            super_folders = queries_data.get("super_folders", [])
            if not super_folders:
                print("[定时任务] 没有超级文件夹，跳过执行")
                return

            # 收集超级文件夹中的所有语句
            all_queries = []
            folder_names = []

            for sf in super_folders:
                sf_name = sf.get("name", "未知")
                folder_ids = sf.get("folder_ids", [])
                execution_log_entry = f"超级文件夹: {sf_name}"

                for fid in folder_ids:
                    # 获取文件夹名称
                    for f in queries_data.get("folders", []):
                        if f.get("id") == fid:
                            folder_names.append(f.get("name", "未知"))
                            break

                    # 获取文件夹中的语句
                    folder_queries = [q for q in queries_data.get("queries", []) if q.get("folder_id") == fid]
                    all_queries.extend(folder_queries)

                print(f"[定时任务] {sf_name}: {len(folder_queries)} 条语句")

            if not all_queries:
                print("[定时任务] 超级文件夹中没有查询语句，跳过执行")
                return

            # 去重（同一个语句可能在多个超级文件夹中）
            seen_ids = set()
            unique_queries = []
            for q in all_queries:
                qid = q.get("id")
                if qid not in seen_ids:
                    seen_ids.add(qid)
                    unique_queries.append(q)
            all_queries = unique_queries

            print(f"[定时任务] 共 {len(all_queries)} 条唯一语句")

            excluded = load_excluded()
            all_results = []
            execution_log = [f"执行超级文件夹: {', '.join(set(folder_names))}"]
            queries_with_results = []  # 记录有结果的查询
            processed = 0

            # 逐条执行查询
            for query_item in all_queries:
                query_name = query_item.get("name", "未命名")
                query_str = query_item.get("query", "")
                platforms = query_item.get("platforms", ["fofa", "hunter", "quake"])

                processed += 1
                if processed % 10 == 0:
                    print(f"[定时任务] 进度: {processed}/{len(all_queries)}")

                query_results = []

                # 并行查询各平台
                with ThreadPoolExecutor(max_workers=3) as executor:
                    futures = {}

                    if "fofa" in platforms:
                        futures[executor.submit(_search_fofa, query_str, excluded, False, 1, 100)] = "fofa"
                    if "hunter" in platforms:
                        futures[executor.submit(_search_hunter, query_str, excluded, 100)] = "hunter"
                    if "quake" in platforms:
                        futures[executor.submit(_search_quake, query_str, excluded, 100)] = "quake"

                    for future in as_completed(futures):
                        platform = futures[future]
                        try:
                            if platform == "fofa":
                                results, _, errors, _ = future.result()
                            else:
                                results, _, errors = future.result()
                            query_results.extend(results)
                            if errors:
                                execution_log.append(f"  {platform} 错误: {errors[0]}")
                        except Exception as e:
                            execution_log.append(f"  {platform} 异常: {str(e)}")

                all_results.extend(query_results)

                # 记录所有执行的语句
                if query_results:
                    execution_log.append(f"执行: {query_name} - {len(query_results)} 条结果")
                    queries_with_results.append({
                        "name": query_name,
                        "query": query_str,
                        "results_count": len(query_results)
                    })
                else:
                    execution_log.append(f"执行: {query_name} - 0 条结果")

                # 速率限制：每条语句间隔 1 秒
                time.sleep(1)

            # 检测新增资产
            new_assets = detect_new_assets(all_results)

            # 发送邮件通知（无论是否有新增资产）
            send_notification_email(new_assets, queries_with_results, execution_log)

            # 更新配置
            config = load_scheduler_config()
            config["last_run"] = datetime.now().isoformat()
            config["next_run"] = calculate_next_run(config["schedule_time"])

            # 添加到执行历史
            history_entry = {
                "timestamp": datetime.now().isoformat(),
                "total_results": len(all_results),
                "new_assets": len(new_assets),
                "execution_log": execution_log[:50]  # 只保存前50条日志
            }
            config["execution_history"].insert(0, history_entry)
            config["execution_history"] = config["execution_history"][:100]  # 只保留最近100条记录

            save_scheduler_config(config)

            print(f"[定时任务] 执行完成: {len(all_results)} 条结果, {len(new_assets)} 条新增资产")

        except Exception as e:
            print(f"[定时任务] 执行失败: {e}")
            import traceback
            traceback.print_exc()


def detect_new_assets(results):
    """检测新增资产"""
    history = load_search_history()

    # 生成当前结果的指纹
    current_ips = set()
    current_domains = set()

    for r in results:
        ip = r.get("ip")
        domain = r.get("domain")
        if ip:
            current_ips.add(ip)
        if domain:
            current_domains.add(domain)

    # 获取历史指纹
    prev_data = history.get("scheduled_task", {})
    prev_ips = set(prev_data.get("ips", []))
    prev_domains = set(prev_data.get("domains", []))

    # 检测新增资产
    new_ips = current_ips - prev_ips
    new_domains = current_domains - prev_domains

    # 更新历史记录
    history["scheduled_task"] = {
        "ips": list(current_ips),
        "domains": list(current_domains),
        "timestamp": int(time.time())
    }
    save_search_history(history)

    # 构建新增资产列表
    new_assets = []
    for r in results:
        ip = r.get("ip")
        domain = r.get("domain")
        if ip in new_ips or domain in new_domains:
            new_assets.append(r)

    return new_assets


def send_notification_email(new_assets, queries_with_results, execution_log):
    """发送通知邮件"""
    config = load_email_config()

    if not config.get("enabled") or not config.get("recipients"):
        print("[邮件通知] 邮件功能未启用或没有收件人")
        return

    # 构建邮件主题
    if new_assets:
        subject = f"[资产聚合平台] 定时任务执行完成 - 发现 {len(new_assets)} 条新增资产"
    else:
        subject = f"[资产聚合平台] 定时任务执行完成 - 未发现新增资产"

    # 构建执行的测绘语句列表
    queries_html = ""
    if queries_with_results:
        queries_html = """
        <div style="margin-bottom: 15px;">
            <h4 style="margin-bottom: 10px; color: #2e7d32;">执行的测绘语句</h4>
            <table>
                <tr>
                    <th>语句名称</th>
                    <th>查询语句</th>
                    <th>结果数</th>
                </tr>
        """
        for q in queries_with_results[:20]:  # 最多显示20条
            queries_html += f"""
                <tr>
                    <td>{q.get('name', '')}</td>
                    <td style="font-size: 11px; word-break: break-all;">{q.get('query', '')}</td>
                    <td>{q.get('results_count', 0)}</td>
                </tr>
            """
        queries_html += "</table></div>"

    # 构建新增资产列表
    asset_html = ""
    if new_assets:
        asset_rows = ""
        for asset in new_assets[:50]:  # 最多显示50条
            asset_rows += f"""
            <tr>
                <td>{asset.get('platform', '')}</td>
                <td>{asset.get('ip', '')}</td>
                <td>{asset.get('port', '')}</td>
                <td>{asset.get('domain', '')}</td>
                <td>{asset.get('title', '')[:50]}</td>
            </tr>
            """
        asset_html = f"""
        <div style="margin-bottom: 15px;">
            <h4 style="margin-bottom: 10px; color: #dc3545;">新增资产列表</h4>
            <table>
                <tr>
                    <th>平台</th>
                    <th>IP</th>
                    <th>端口</th>
                    <th>域名</th>
                    <th>标题</th>
                </tr>
                {asset_rows}
            </table>
        </div>
        """

    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
            .container {{ max-width: 800px; margin: 0 auto; padding: 20px; }}
            .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px 10px 0 0; }}
            .content {{ background: #f9f9f9; padding: 20px; border: 1px solid #ddd; border-top: none; }}
            .footer {{ background: #f1f1f1; padding: 10px; border: 1px solid #ddd; border-top: none; border-radius: 0 0 10px 10px; font-size: 12px; color: #666; }}
            table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
            th, td {{ padding: 8px; text-align: left; border-bottom: 1px solid #ddd; font-size: 12px; }}
            th {{ background-color: #667eea; color: white; }}
            .highlight {{ background-color: #fff3cd; padding: 10px; border-radius: 5px; margin: 10px 0; }}
            .success {{ background-color: #d4edda; padding: 10px; border-radius: 5px; margin: 10px 0; color: #155724; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>资产聚合平台 - 定时任务报告</h2>
            </div>
            <div class="content">
                <p><strong>执行时间：</strong>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p><strong>新增资产：</strong>{len(new_assets)} 条</p>

                {f'<div class="highlight"><strong>发现 {len(new_assets)} 条新增资产！</strong></div>' if new_assets else '<div class="success"><strong>未发现新增资产</strong></div>'}

                {queries_html}
                {asset_html}
            </div>
            <div class="footer">
                <p>此邮件由资产聚合平台自动发送，请勿回复。</p>
            </div>
        </div>
    </body>
    </html>
    """

    result = send_email(subject, html_content, "html")
    print(f"[邮件通知] {result.get('message', result.get('error', '未知错误'))}")


class Scheduler:
    """定时任务调度器"""

    def __init__(self, app):
        self.app = app
        self.running = False
        self.thread = None

    def start(self):
        """启动调度器"""
        if self.running:
            return

        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        print("[调度器] 已启动")

    def stop(self):
        """停止调度器"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        print("[调度器] 已停止")

    def _run(self):
        """运行调度器"""
        while self.running:
            try:
                config = load_scheduler_config()

                if not config.get("enabled"):
                    time.sleep(60)  # 每分钟检查一次
                    continue

                now = datetime.now()
                schedule_time = config.get("schedule_time", "08:00")
                hour, minute = map(int, schedule_time.split(":"))

                # 检查是否到达执行时间
                if now.hour == hour and now.minute == minute:
                    # 检查今天是否已经执行过
                    last_run = config.get("last_run")
                    if last_run:
                        last_run_dt = datetime.fromisoformat(last_run)
                        if last_run_dt.date() == now.date():
                            time.sleep(60)
                            continue

                    # 执行任务
                    execute_scheduled_task(self.app)

                time.sleep(30)  # 每30秒检查一次

            except Exception as e:
                print(f"[调度器] 错误: {e}")
                time.sleep(60)

    def trigger_now(self):
        """立即触发执行"""
        thread = threading.Thread(target=execute_scheduled_task, args=(self.app,), daemon=True)
        thread.start()
        return True
