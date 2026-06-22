"""
资产聚合平台 - 主应用
整合 FOFA、Hunter、Quake 三个平台
"""

import os
import json
import time
import uuid
import secrets
import html
import re
import hashlib
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, request, jsonify, render_template, redirect, url_for, session
from flask_cors import CORS
from api.fofa import FofaAPI
from api.hunter import HunterAPI
from api.quake import QuakeAPI
from email_sender import load_email_config, save_email_config, send_asset_change_notification, test_email_config, detect_smtp_config
from scheduler import Scheduler, load_scheduler_config, save_scheduler_config, calculate_next_run


def sanitize_input(text):
    """清理用户输入，防止 XSS"""
    if not text:
        return ""
    return html.escape(str(text)).strip()

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # 用于 session

# 安全 CORS 配置 - 只允许本域访问
CORS(app, resources={
    r"/api/*": {
        "origins": ["http://43.251.225.167:8000", "http://127.0.0.1:8000", "http://localhost:8000"],
        "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        "allow_headers": ["Content-Type", "Authorization", "X-CSRF-Token"],
        "supports_credentials": True
    }
})

# 隐藏服务器信息
@app.after_request
def hide_server_info(response):
    """隐藏服务器技术栈信息"""
    response.headers['Server'] = 'Asset-Aggregator'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response


# 统一认证中间件 - 收敛 API 端点访问控制
@app.before_request
def auth_middleware():
    """统一认证检查"""
    # 允许无需认证的路径
    public_paths = ['/', '/api/verify']
    if request.path in public_paths:
        return None

    # 允许静态文件
    if request.path.startswith('/static/'):
        return None

    # API 端点需要认证
    if request.path.startswith('/api/'):
        if not verify_token():
            return jsonify({"error": "未授权访问，请先登录"}), 401

    # 页面路由认证（支持 URL 参数或 Header 传递 Token）
    if request.path in ['/dashboard', '/test']:
        # 检查 URL 参数
        token = request.args.get("token", "")
        if token == ACCESS_TOKEN:
            return None
        # 检查 Header
        auth_header = request.headers.get("Authorization", "").replace("Bearer ", "")
        if auth_header == ACCESS_TOKEN:
            return None
        return jsonify({"error": "未授权访问"}), 401

    return None


# 定时任务调度器
scheduler = None


# 自定义错误处理 - 不泄露服务器信息
@app.errorhandler(400)
def bad_request(e):
    """400 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "请求格式错误"}), 400
    return "请求格式错误", 400


@app.errorhandler(401)
def unauthorized(e):
    """401 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "未授权访问"}), 401
    return "未授权访问", 401


@app.errorhandler(403)
def forbidden(e):
    """403 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "禁止访问"}), 403
    return "禁止访问", 403


@app.errorhandler(404)
def not_found(e):
    """404 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "资源不存在"}), 404
    return "页面不存在", 404


@app.errorhandler(405)
def method_not_allowed(e):
    """405 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "请求方法不允许"}), 405
    return "请求方法不允许", 405


@app.errorhandler(500)
def internal_error(e):
    """500 错误处理"""
    if request.path.startswith('/api/'):
        return jsonify({"error": "服务器内部错误"}), 500
    return "服务器内部错误", 500


def generate_csrf_token():
    """生成 CSRF Token"""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


def verify_csrf_token():
    """验证 CSRF Token"""
    # 对于 GET 请求，不需要验证 CSRF
    if request.method in ['GET', 'HEAD', 'OPTIONS']:
        return True

    # 如果使用 Bearer Token 认证，跳过 CSRF 验证
    # Bearer Token 本身提供了足够的安全保护
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return True

    # 从 Header 或表单获取 CSRF Token
    csrf_token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
    session_token = session.get('csrf_token')

    if not csrf_token or not session_token:
        return False

    return csrf_token == session_token

# 生成随机 Token
ACCESS_TOKEN = secrets.token_urlsafe(32)
print(f"\n{'='*60}")
print(f"访问 Token: {ACCESS_TOKEN}")
print(f"{'='*60}\n")

# 排除记录文件
EXCLUDED_FILE = "excluded.json"
QUERIES_FILE = "queries.json"

# API 实例
fofa_api = None
hunter_api = None
quake_api = None

# 平台字段索引映射
PLATFORM_FIELDS = {
    "fofa": {"ip": 0, "port": 1, "host": 2, "protocol": 3, "domain": 4, "title": 5, "server": 6},
    "hunter": {"ip": 0, "port": 1, "domain": 2, "title": 3, "protocol": 4, "server": 5},
    "quake": {"ip": 0, "port": 1, "domain": 2, "title": 3, "protocol": 4, "server": 5},
}


# ==================== JSON 文件读写 ====================

def load_json(filepath, default=None):
    """通用 JSON 文件加载"""
    if default is None:
        default = {}
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    return default


def save_json(filepath, data):
    """通用 JSON 文件保存"""
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def load_excluded():
    """加载排除记录"""
    default = {"title": [], "ip": [], "domain": [], "company": []}
    data = load_json(EXCLUDED_FILE, default)
    # 确保 company 字段存在（兼容旧数据）
    if "company" not in data:
        data["company"] = []
    return data


def save_excluded(excluded):
    """保存排除记录"""
    save_json(EXCLUDED_FILE, excluded)


def load_queries():
    """加载检索语句（合并普通数据和超级文件夹数据）"""
    data = load_json(QUERIES_FILE, {"queries": [], "folders": []})

    # 合并超级文件夹数据
    sf_data = data.get("super_folders_data", {})
    if sf_data:
        # 将超级文件夹的文件夹和语句合并到主数据中
        data["folders"] = data.get("folders", []) + sf_data.get("folders", [])
        data["queries"] = data.get("queries", []) + sf_data.get("queries", [])

    return data


def save_queries(queries_data):
    """保存检索语句（分离普通数据和超级文件夹数据）"""
    # 提取超级文件夹专用的文件夹和语句
    sf_folder_ids = set()
    for sf in queries_data.get("super_folders", []):
        for fid in sf.get("folder_ids", []):
            sf_folder_ids.add(fid)

    # 分离普通文件夹和超级文件夹文件夹
    sf_folders = []
    normal_folders = []
    for f in queries_data.get("folders", []):
        if f.get("id") in sf_folder_ids or f.get("type") == "super_folder":
            sf_folders.append(f)
        else:
            normal_folders.append(f)

    # 分离普通语句和超级文件夹语句
    sf_queries = []
    normal_queries = []
    for q in queries_data.get("queries", []):
        if q.get("folder_id") in sf_folder_ids:
            sf_queries.append(q)
        else:
            normal_queries.append(q)

    # 保存分离后的数据
    save_data = {
        "folders": normal_folders,
        "queries": normal_queries,
        "super_folders": queries_data.get("super_folders", []),
        "super_folders_data": {
            "folders": sf_folders,
            "queries": sf_queries
        }
    }

    save_json(QUERIES_FILE, save_data)


# ==================== 工具函数 ====================

def generate_id():
    """生成唯一 ID"""
    return str(uuid.uuid4())[:8]


def init_apis():
    """初始化 API 实例"""
    global fofa_api, hunter_api, quake_api

    try:
        import config
        fofa_email = getattr(config, 'FOFA_EMAIL', '')
        fofa_key = getattr(config, 'FOFA_KEY', '')
        hunter_key = getattr(config, 'HUNTER_KEY', '')
        quake_key = getattr(config, 'QUAKE_KEY', '')
    except ImportError:
        fofa_email = os.getenv("FOFA_EMAIL", "")
        fofa_key = os.getenv("FOFA_KEY", "")
        hunter_key = os.getenv("HUNTER_KEY", "")
        quake_key = os.getenv("QUAKE_KEY", "")

    if fofa_email and fofa_key:
        fofa_api = FofaAPI(fofa_email, fofa_key)
        print(f"FOFA API 已初始化 (邮箱: {fofa_email})")

    if hunter_key:
        hunter_api = HunterAPI(hunter_key)
        print("Hunter API 已初始化")

    if quake_key:
        quake_api = QuakeAPI(quake_key)
        print("Quake API 已初始化")


def verify_token():
    """验证 Token - 严格验证 Bearer 格式"""
    auth_header = request.headers.get("Authorization", "")

    # 严格要求 Bearer 前缀
    if not auth_header.startswith("Bearer "):
        return False

    # 提取 token（去掉 "Bearer " 前缀）
    token = auth_header[7:]  # len("Bearer ") = 7

    # 验证 token 长度（防止空 token）
    if not token or len(token) < 10:
        return False

    return token == ACCESS_TOKEN


def is_excluded(item, excluded, platform="fofa"):
    """检查是否被排除"""
    fields = PLATFORM_FIELDS.get(platform, PLATFORM_FIELDS["fofa"])
    ip = str(item[fields["ip"]]) if len(item) > fields["ip"] else ""
    port = str(item[fields["port"]]) if len(item) > fields["port"] else ""

    # 检查 IP（精确匹配 + 通配符匹配，合并为单次遍历）
    for excluded_ip in excluded.get("ip", []):
        if excluded_ip == ip:
            return True
        if excluded_ip.endswith("*") and ip.startswith(excluded_ip[:-1]):
            return True
        if excluded_ip.endswith(".0/24") and ip.startswith(excluded_ip[:-5]):
            return True

    # 检查域名（精确匹配 + 通配符匹配）
    domain = str(item[fields["domain"]]) if len(item) > fields["domain"] else ""

    # 如果域名为空，构造 host（IP:端口）用于匹配
    host = ip + ":" + port if port else ip

    for excluded_domain in excluded.get("domain", []):
        # 精确匹配域名
        if excluded_domain == domain:
            return True
        # 精确匹配 host（IP:端口）
        if excluded_domain == host:
            return True
        # 通配符匹配：*.baidu.com 匹配 abc.baidu.com
        if excluded_domain.startswith("*."):
            suffix = excluded_domain[1:]  # 例如 .baidu.com
            if domain and domain.endswith(suffix):
                return True
            # 也检查 host 是否匹配（例如 *.168.1.1:8080）
            if host and host.endswith(suffix):
                return True

    # 检查标题
    title = str(item[fields["title"]]) if len(item) > fields["title"] else ""
    for excluded_title in excluded.get("title", []):
        if excluded_title in title:
            return True

    # 检查公司名称（标题中包含公司名称关键词）
    for company_name in excluded.get("company", []):
        if company_name in title:
            return True

    return False


# ==================== 平台搜索与结果处理 ====================

def _normalize_protocol(raw_protocol):
    """标准化协议名称"""
    if not raw_protocol:
        return ""
    raw = raw_protocol.lower()
    if "ssl" in raw or "https" in raw:
        return "https"
    if "http" in raw:
        return "http"
    return raw_protocol


def _build_host_field(ip, port, domain):
    """构建主机字段（域名|||IP:端口）"""
    ip_port = f"{ip}:{port}" if port else ip
    return f"{domain}|||{ip_port}" if domain else ip_port


def _search_fofa(query, excluded, fetch_all=False, max_pages=10, size=100, page=1, extra_fields=None):
    """FOFA 搜索并返回结果"""
    if not fofa_api:
        return [], [], [], 0

    results = []
    raw_results = []
    errors = []
    total_results = 0

    pages = range(1, max_pages + 1) if fetch_all else [page]

    for current_page in pages:
        fofa_result = fofa_api.search(query, current_page, size)
        if "error" in fofa_result:
            errors.append(f"FOFA: {fofa_result['error']}")
            break

        page_results = fofa_result.get("results", [])
        if not page_results:
            break

        total_results = fofa_result.get("total", 0)

        for item in page_results:
            ip = str(item[0]) if len(item) > 0 else ""
            if ip == "0.0.0.0":
                continue
            raw_results.append(item)
            if not is_excluded(item, excluded, "fofa"):
                entry = {
                    "platform": "FOFA",
                    "ip": ip,
                    "port": str(item[1]) if len(item) > 1 else "",
                    "host": str(item[2]) if len(item) > 2 else "",
                    "protocol": str(item[3]) if len(item) > 3 else "",
                    "domain": str(item[4]) if len(item) > 4 else "",
                    "title": str(item[5]) if len(item) > 5 else "",
                    "server": str(item[6]) if len(item) > 6 else ""
                }
                if extra_fields:
                    entry.update(extra_fields)
                results.append(entry)

        if not fetch_all:
            break

    return results, raw_results, errors, total_results


def _search_hunter(query, excluded, size=100, extra_fields=None):
    """Hunter 搜索并返回结果"""
    if not hunter_api:
        return [], [], []

    results = []
    raw_results = []
    errors = []

    hunter_result = hunter_api.search(query, page=1, page_size=size)
    if "error" in hunter_result:
        errors.append(f"Hunter: {hunter_result['error']}")
    else:
        for item in hunter_result.get("results", []):
            raw_results.append(item)
            if not is_excluded(item, excluded, "hunter"):
                ip = str(item[0]) if len(item) > 0 else ""
                port = str(item[1]) if len(item) > 1 else ""
                domain = str(item[2]) if len(item) > 2 else ""
                raw_protocol = str(item[4]) if len(item) > 4 else ""

                entry = {
                    "platform": "Hunter",
                    "ip": ip,
                    "port": port,
                    "host": _build_host_field(ip, port, domain),
                    "domain": domain,
                    "title": str(item[3]).strip() if len(item) > 3 else "",
                    "protocol": _normalize_protocol(raw_protocol),
                    "server": str(item[5]) if len(item) > 5 else ""
                }
                if extra_fields:
                    entry.update(extra_fields)
                results.append(entry)

    return results, raw_results, errors


def _search_quake(query, excluded, size=100, extra_fields=None):
    """Quake 搜索并返回结果"""
    if not quake_api:
        return [], [], []

    results = []
    raw_results = []
    errors = []

    quake_result = quake_api.search(query, 1, size)
    if "error" in quake_result:
        errors.append(f"Quake: {quake_result['error']}")
    else:
        for item in quake_result.get("results", []):
            raw_results.append(item)
            if not is_excluded(item, excluded, "quake"):
                ip = str(item[0]) if len(item) > 0 else ""
                port = str(item[1]) if len(item) > 1 else ""
                domain = str(item[2]) if len(item) > 2 else ""
                raw_protocol = str(item[4]) if len(item) > 4 else ""

                entry = {
                    "platform": "Quake",
                    "ip": ip,
                    "port": port,
                    "host": _build_host_field(ip, port, domain),
                    "domain": domain,
                    "title": str(item[3]).strip() if len(item) > 3 else "",
                    "protocol": _normalize_protocol(raw_protocol),
                    "server": str(item[5]) if len(item) > 5 else ""
                }
                if extra_fields:
                    entry.update(extra_fields)
                results.append(entry)

    return results, raw_results, errors


def _combine_queries(queries):
    """将多个查询语句合并为一个（使用 OR 逻辑）

    FOFA/Hunter/Quake 都支持 || 作为 OR 操作符
    """
    if not queries:
        return ""

    if len(queries) == 1:
        return queries[0].get("query", "")

    # 合并所有查询语句
    combined_parts = []
    for q in queries:
        query_str = q.get("query", "").strip()
        if query_str:
            # 如果语句包含多个条件（有 &&），需要用括号包裹
            if "&&" in query_str:
                combined_parts.append(f"({query_str})")
            else:
                combined_parts.append(query_str)

    # 使用 || 连接所有语句
    return " || ".join(combined_parts)


def _execute_queries(queries_to_run, fetch_all=False, max_pages=10, size=100, execution_log=None):
    """通用查询执行引擎"""
    excluded = load_excluded()

    all_results = []
    all_raw_results = []
    all_errors = []
    total_api_results = 0

    if execution_log is None:
        execution_log = []

    # 平台查询限制（每个平台最多支持的 OR 连接符数量）
    PLATFORM_LIMITS = {
        "fofa": 3,     # FOFA 长查询会丢失结果，限制为 3 个 OR
        "hunter": 5,   # Hunter 最多 5 个 ||（6 个查询条件）
        "quake": 50    # Quake 估计值
    }

    def _execute_single_query(query_item):
        """执行单个查询（所有平台并行）"""
        query = query_item.get("query", "")
        platforms = query_item.get("platforms", ["fofa", "hunter", "quake"])
        query_name = query_item.get("name", query)

        extra = {"query_name": query_name} if len(queries_to_run) > 1 else {}

        q_results = []
        q_raw = []
        q_errors = []
        q_total = 0

        # 并行执行各平台
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {}

            if "fofa" in platforms:
                futures[executor.submit(_search_fofa, query, excluded, fetch_all, max_pages, size, 1, extra)] = "fofa"
            if "hunter" in platforms:
                futures[executor.submit(_search_hunter, query, excluded, size, extra)] = "hunter"
            if "quake" in platforms:
                futures[executor.submit(_search_quake, query, excluded, size, extra)] = "quake"

            for future in as_completed(futures):
                platform = futures[future]
                try:
                    if platform == "fofa":
                        r, raw, e, t = future.result()
                        q_total = max(q_total, t)
                    else:
                        r, raw, e = future.result()
                    q_results.extend(r)
                    q_raw.extend(raw)
                    q_errors.extend(e)
                except Exception as e:
                    q_errors.append(f"{platform}: {str(e)}")

        return query_name, q_results, q_raw, q_errors, q_total

    def _execute_batch_for_platform(queries_batch, platform):
        """为特定平台执行一批查询"""
        combined_query = _combine_queries(queries_batch)
        query_item = {
            "query": combined_query,
            "platforms": [platform],
            "name": f"{platform}_batch({len(queries_batch)})"
        }
        return _execute_single_query(query_item)

    # 批量执行时合并查询语句
    combined_queries = {}  # 保存每个平台的合并语句
    if len(queries_to_run) > 1:
        # 获取所有使用的平台
        all_platforms = set()
        for q in queries_to_run:
            all_platforms.update(q.get("platforms", ["fofa", "hunter", "quake"]))

        execution_log.append(f"批量执行 {len(queries_to_run)} 条语句")

        # 按平台分别执行，每个平台根据自己的限制分批
        for platform in all_platforms:
            limit = PLATFORM_LIMITS.get(platform, 10)
            batch_size = limit + 1  # 每批的查询数量（limit 是 || 的数量，所以查询数是 limit + 1）

            platform_queries = []  # 保存该平台的所有合并语句

            # 分批执行
            for i in range(0, len(queries_to_run), batch_size):
                batch = queries_to_run[i:i + batch_size]

                if len(batch) > 1:
                    combined_query = _combine_queries(batch)
                    execution_log.append(f"  {platform}: 合并 {len(batch)} 条语句 (批次 {i//batch_size + 1})")
                else:
                    combined_query = batch[0].get("query", "")
                    execution_log.append(f"  {platform}: 执行 1 条语句")

                # 保存该平台的合并语句
                platform_queries.append(combined_query)

                # 构造查询项
                query_item = {
                    "query": combined_query,
                    "platforms": [platform],
                    "name": f"批量({len(queries_to_run)}条)"
                }

                # 执行查询
                query_name, results, raw, errors, total = _execute_single_query(query_item)

                execution_log.append(f"    结果: {len(results)} 条, 错误: {len(errors)} 条")

                all_results.extend(results)
                all_raw_results.extend(raw)
                all_errors.extend(errors)
                total_api_results = max(total_api_results, total)

                # 批次之间添加延迟
                if i + batch_size < len(queries_to_run):
                    time.sleep(1)

            # 保存该平台的所有合并语句（用换行符连接多个批次）
            combined_queries[platform] = "\n".join(platform_queries)

        execution_log.append(f"执行完成: 共 {len(all_results)} 条结果, {len(all_errors)} 个错误")
    else:
        # 单个查询直接执行
        platform = queries_to_run[0].get("platforms", ["fofa"])[0]
        combined_queries[platform] = queries_to_run[0].get("query", "")
        query_name, results, raw, errors, total = _execute_single_query(queries_to_run[0])
        execution_log.append(f"执行: {query_name}")
        execution_log.append(f"  结果: {len(results)} 条, 错误: {len(errors)} 条")
        all_results.extend(results)
        all_raw_results.extend(raw)
        all_errors.extend(errors)
        total_api_results = max(total_api_results, total)

    return all_results, all_raw_results, all_errors, total_api_results, execution_log, combined_queries


# ==================== 路由 ====================

@app.route("/")
def index():
    """首页 - 显示登录页面"""
    return render_template("auth.html")


@app.route("/dashboard")
def dashboard():
    """控制面板 - 需要登录"""
    csrf_token = generate_csrf_token()
    return render_template("index.html", csrf_token=csrf_token)


@app.route("/api/verify", methods=["POST"])
def verify():
    """验证 Token 是否有效"""
    if verify_token():
        return jsonify({"success": True, "message": "Token 有效"})
    return jsonify({"success": False, "message": "Token 无效"}), 401


# 测试端点已在生产环境中禁用
# @app.route("/test")
# def test():
#     """测试页面"""
#     return render_template("test.html")


@app.route("/api/search", methods=["POST"])
def search():
    """搜索接口"""
    try:
        if not verify_token():
            return jsonify({"error": "Token 无效"}), 401

        data = request.json
        if not data:
            return jsonify({"error": "无效的请求数据"}), 400

        query = data.get("query", "")
        platforms = data.get("platforms", ["fofa", "hunter", "quake"])
        page = data.get("page", 1)
        size = data.get("size", 100)
        fetch_all = data.get("fetchAll", False)
        max_pages = data.get("maxPages", 10)

        excluded = load_excluded()
        results = []
        raw_results = []
        errors = []
        total_results = 0

        # 并行执行各平台搜索
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {}

            if "fofa" in platforms:
                futures[executor.submit(_search_fofa, query, excluded, fetch_all, max_pages, size, page)] = "fofa"

            if "hunter" in platforms:
                futures[executor.submit(_search_hunter, query, excluded, size)] = "hunter"

            if "quake" in platforms:
                futures[executor.submit(_search_quake, query, excluded, size)] = "quake"

            for future in as_completed(futures):
                platform = futures[future]
                try:
                    if platform == "fofa":
                        r, raw, e, t = future.result()
                        total_results = max(total_results, t)
                    else:
                        r, raw, e = future.result()
                    results.extend(r)
                    raw_results.extend(raw)
                    errors.extend(e)
                except Exception as e:
                    errors.append(f"{platform}: {str(e)}")

        # 资产变更检测和邮件通知
        if results:
            try:
                # 加载历史结果进行对比
                history_file = "search_history.json"
                history = {}
                if os.path.exists(history_file):
                    with open(history_file, "r", encoding="utf-8") as f:
                        history = json.load(f)

                # 生成结果指纹（基于 IP 和域名）
                current_ips = set(r.get("ip") for r in results if r.get("ip"))
                current_domains = set(r.get("domain") for r in results if r.get("domain"))

                # 获取历史指纹
                query_key = query[:50]  # 使用查询的前50个字符作为键
                prev_data = history.get(query_key, {})
                prev_ips = set(prev_data.get("ips", []))
                prev_domains = set(prev_data.get("domains", []))

                # 检测新增资产
                new_ips = current_ips - prev_ips
                new_domains = current_domains - prev_domains

                # 如果有新资产，发送邮件通知
                if new_ips or new_domains:
                    details = f"查询: {query}\n\n"
                    if new_ips:
                        details += f"新增 IP ({len(new_ips)} 个):\n"
                        for ip in list(new_ips)[:10]:  # 最多显示10个
                            details += f"  - {ip}\n"
                        if len(new_ips) > 10:
                            details += f"  ... 还有 {len(new_ips) - 10} 个\n"
                    if new_domains:
                        details += f"\n新增域名 ({len(new_domains)} 个):\n"
                        for domain in list(new_domains)[:10]:
                            details += f"  - {domain}\n"
                        if len(new_domains) > 10:
                            details += f"  ... 还有 {len(new_domains) - 10} 个\n"

                    send_asset_change_notification("新增资产", details)

                # 更新历史记录
                history[query_key] = {
                    "ips": list(current_ips),
                    "domains": list(current_domains),
                    "timestamp": int(time.time())
                }
                with open(history_file, "w", encoding="utf-8") as f:
                    json.dump(history, f, ensure_ascii=False, indent=2)
            except Exception as e:
                print(f"资产变更检测错误: {e}")

        return jsonify({
            "success": True,
            "total": total_results,
            "fetched": len(raw_results),
            "returned": len(results),
            "results": results,
            "errors": errors if errors else None
        })

    except Exception as e:
        print(f"搜索错误: {e}")
        return jsonify({
            "success": False,
            "error": str(e),
            "total": 0,
            "results": [],
            "errors": [str(e)]
        }), 500


# ==================== 排除管理 ====================

@app.route("/api/exclude", methods=["POST"])
def exclude():
    """添加排除记录"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    exclude_type = sanitize_input(data.get("type", ""))
    value = sanitize_input(data.get("value", ""))

    # 验证 exclude_type 是有效值
    valid_types = ["title", "ip", "domain", "company"]
    if exclude_type not in valid_types or not value:
        return jsonify({"error": "参数不完整"}), 400

    excluded = load_excluded()
    if exclude_type not in excluded:
        excluded[exclude_type] = []

    if value not in excluded[exclude_type]:
        excluded[exclude_type].append(value)
        save_excluded(excluded)

    return jsonify({"success": True, "message": "已添加排除"})


@app.route("/api/exclude", methods=["GET"])
def get_excluded():
    """获取排除记录"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401
    return jsonify({"success": True, "data": load_excluded()})


@app.route("/api/exclude", methods=["DELETE"])
def delete_excluded():
    """删除排除记录"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    exclude_type = sanitize_input(data.get("type", ""))
    value = sanitize_input(data.get("value", ""))

    excluded = load_excluded()
    if exclude_type in excluded and value in excluded[exclude_type]:
        excluded[exclude_type].remove(value)
        save_excluded(excluded)

    return jsonify({"success": True, "message": "已删除排除"})


# ==================== 检索语句管理 ====================

@app.route("/api/queries", methods=["GET"])
def get_queries():
    """获取所有检索语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401
    return jsonify({"success": True, "data": load_queries()})


@app.route("/api/queries", methods=["POST"])
def add_query():
    """添加检索语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    query = sanitize_input(data.get("query", ""))
    name = sanitize_input(data.get("name", ""))
    platforms = data.get("platforms", ["fofa", "hunter", "quake"])
    folder_id = data.get("folderId")

    if not query:
        return jsonify({"error": "检索语句不能为空"}), 400

    # 验证 platforms 是有效列表
    valid_platforms = ["fofa", "hunter", "quake"]
    if not isinstance(platforms, list):
        platforms = ["fofa", "hunter", "quake"]
    platforms = [p for p in platforms if p in valid_platforms]

    queries_data = load_queries()
    query_id = generate_id()

    new_query = {
        "id": query_id,
        "name": name or f"查询 {query_id}",
        "query": query,
        "platforms": platforms,
        "folder_id": folder_id,
        "created_at": str(int(time.time()))
    }

    queries_data["queries"].append(new_query)
    save_queries(queries_data)
    return jsonify({"success": True, "message": "已添加", "data": new_query})


@app.route("/api/queries/<query_id>", methods=["PUT"])
def update_query(query_id):
    """更新检索语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    name = sanitize_input(data.get("name", ""))
    queries_data = load_queries()

    for q in queries_data["queries"]:
        if q.get("id") == query_id:
            if name:
                q["name"] = name
            break

    save_queries(queries_data)
    return jsonify({"success": True, "message": "已更新"})


@app.route("/api/queries/<query_id>", methods=["DELETE"])
def delete_query(query_id):
    """删除检索语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    queries_data = load_queries()
    queries_data["queries"] = [q for q in queries_data["queries"] if q.get("id") != query_id]
    save_queries(queries_data)
    return jsonify({"success": True, "message": "已删除"})


@app.route("/api/queries/<query_id>/move", methods=["POST"])
def move_query(query_id):
    """移动检索语句到文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    folder_id = data.get("folderId")
    queries_data = load_queries()

    for q in queries_data["queries"]:
        if q.get("id") == query_id:
            q["folder_id"] = folder_id
            break

    save_queries(queries_data)
    return jsonify({"success": True, "message": "已移动"})


# ==================== 文件夹管理 ====================

@app.route("/api/folders", methods=["GET"])
def get_folders():
    """获取所有文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    queries_data = load_queries()
    folders = queries_data.get("folders", [])

    # 用 defaultdict 单次遍历统计每个文件夹的语句数量
    count_map = defaultdict(int)
    for q in queries_data.get("queries", []):
        fid = q.get("folder_id")
        if fid:
            count_map[fid] += 1

    for folder in folders:
        folder["query_count"] = count_map.get(folder["id"], 0)

    return jsonify({"success": True, "data": folders})


@app.route("/api/folders", methods=["POST"])
def create_folder():
    """创建文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    name = sanitize_input(data.get("name", ""))

    if not name:
        return jsonify({"error": "文件夹名称不能为空"}), 400

    queries_data = load_queries()
    if "folders" not in queries_data:
        queries_data["folders"] = []

    folder_id = generate_id()

    new_folder = {
        "id": folder_id,
        "name": name,
        "created_at": str(int(time.time()))
    }

    queries_data["folders"].append(new_folder)
    save_queries(queries_data)
    return jsonify({"success": True, "message": "已创建", "data": new_folder})


@app.route("/api/folders/<folder_id>", methods=["PUT"])
def update_folder(folder_id):
    """更新文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    name = sanitize_input(data.get("name", ""))
    queries_data = load_queries()

    for f in queries_data.get("folders", []):
        if f.get("id") == folder_id:
            if name:
                f["name"] = name
            break

    save_queries(queries_data)
    return jsonify({"success": True, "message": "已更新"})


@app.route("/api/folders/<folder_id>", methods=["DELETE"])
def delete_folder(folder_id):
    """删除文件夹（不会删除里面的语句）"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    queries_data = load_queries()
    queries_data["folders"] = [f for f in queries_data.get("folders", []) if f.get("id") != folder_id]

    for q in queries_data.get("queries", []):
        if q.get("folder_id") == folder_id:
            q["folder_id"] = None

    save_queries(queries_data)
    return jsonify({"success": True, "message": "已删除"})


@app.route("/api/folders/<folder_id>/execute", methods=["POST"])
def execute_folder(folder_id):
    """执行文件夹中的所有语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json or {}
    fetch_all = data.get("fetchAll", False)
    max_pages = data.get("maxPages", 10)
    size = data.get("size", 100)
    selected_platforms = data.get("platforms")  # 用户选择的平台

    queries_data = load_queries()
    queries_to_run = [q for q in queries_data.get("queries", []) if q.get("folder_id") == folder_id]

    if not queries_to_run:
        return jsonify({"error": "文件夹中没有语句"}), 400

    # 如果用户选择了平台，覆盖查询中保存的平台设置
    if selected_platforms:
        valid_platforms = ["fofa", "hunter", "quake"]
        selected_platforms = [p for p in selected_platforms if p in valid_platforms]
        if selected_platforms:
            for q in queries_to_run:
                q["platforms"] = selected_platforms

    folder_name = "未知文件夹"
    for f in queries_data.get("folders", []):
        if f.get("id") == folder_id:
            folder_name = f.get("name", "未知文件夹")
            break

    execution_log = [f"执行文件夹: {folder_name}"]
    all_results, all_raw, all_errors, _, execution_log, combined_queries = _execute_queries(
        queries_to_run, fetch_all, max_pages, size, execution_log
    )

    return jsonify({
        "success": True,
        "folder_name": folder_name,
        "total": len(all_results),
        "fetched": len(all_raw),
        "results": all_results,
        "errors": all_errors if all_errors else None,
        "execution_log": execution_log,
        "combined_queries": combined_queries  # 返回每个平台的合并语句
    })


@app.route("/api/folders/execute-all", methods=["POST"])
def execute_all_folders():
    """批量执行所有文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json or {}
    fetch_all = data.get("fetchAll", False)
    max_pages = data.get("maxPages", 10)
    size = data.get("size", 100)
    selected_platforms = data.get("platforms")

    queries_data = load_queries()
    folders = queries_data.get("folders", [])

    if not folders:
        return jsonify({"error": "没有文件夹"}), 400

    all_results = []
    all_raw = []
    all_errors = []
    execution_log = ["=== 批量执行所有文件夹 ==="]
    combined_queries_all = {}

    # 遍历每个文件夹
    for folder in folders:
        folder_id = folder.get("id")
        folder_name = folder.get("name", "未知文件夹")

        # 获取该文件夹的语句
        queries_to_run = [q for q in queries_data.get("queries", []) if q.get("folder_id") == folder_id]

        if not queries_to_run:
            execution_log.append(f"跳过 {folder_name}: 无语句")
            continue

        # 如果用户选择了平台，覆盖查询中保存的平台设置
        if selected_platforms:
            valid_platforms = ["fofa", "hunter", "quake"]
            valid_selected = [p for p in selected_platforms if p in valid_platforms]
            if valid_selected:
                for q in queries_to_run:
                    q["platforms"] = valid_selected

        execution_log.append(f"--- 执行文件夹: {folder_name} ({len(queries_to_run)} 条语句) ---")

        # 执行该文件夹的语句
        folder_results, folder_raw, folder_errors, _, folder_log, combined_queries = _execute_queries(
            queries_to_run, fetch_all, max_pages, size
        )

        # 汇总结果
        all_results.extend(folder_results)
        all_raw.extend(folder_raw)
        all_errors.extend(folder_errors)
        execution_log.extend(folder_log)

        # 合并查询语句
        if combined_queries:
            for platform, query in combined_queries.items():
                if platform in combined_queries_all:
                    combined_queries_all[platform] += "\n" + query
                else:
                    combined_queries_all[platform] = query

        execution_log.append(f"  结果: {len(folder_results)} 条")

    execution_log.append(f"\n=== 执行完成 ===")
    execution_log.append(f"总结果: {len(all_results)} 条, 总错误: {len(all_errors)} 个")

    return jsonify({
        "success": True,
        "total": len(all_results),
        "fetched": len(all_raw),
        "results": all_results,
        "errors": all_errors if all_errors else None,
        "execution_log": execution_log,
        "combined_queries": combined_queries_all
    })


@app.route("/api/queries/batch", methods=["POST"])
def batch_search():
    """批量执行检索语句"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    query_ids = data.get("queryIds", [])
    direct_queries = data.get("queries")  # 直接传入的查询语句
    fetch_all = data.get("fetchAll", False)
    max_pages = data.get("maxPages", 10)
    size = data.get("size", 100)
    selected_platforms = data.get("platforms")  # 用户选择的平台

    # 如果直接传入了查询语句，使用它们
    if direct_queries and isinstance(direct_queries, list):
        queries_to_run = direct_queries
    else:
        # 否则从数据库中加载
        queries_data = load_queries()

        if not query_ids:
            queries_to_run = queries_data["queries"]
        else:
            queries_to_run = [q for q in queries_data["queries"] if q.get("id") in query_ids]

    if not queries_to_run:
        return jsonify({"error": "没有找到指定的检索语句"}), 400

    # 如果用户选择了平台，覆盖查询中保存的平台设置
    if selected_platforms:
        valid_platforms = ["fofa", "hunter", "quake"]
        selected_platforms = [p for p in selected_platforms if p in valid_platforms]
        if selected_platforms:
            for q in queries_to_run:
                q["platforms"] = selected_platforms

    all_results, all_raw, all_errors, _, execution_log, combined_queries = _execute_queries(
        queries_to_run, fetch_all, max_pages, size
    )

    return jsonify({
        "success": True,
        "total": len(all_results),
        "fetched": len(all_raw),
        "results": all_results,
        "errors": all_errors if all_errors else None,
        "execution_log": execution_log,
        "combined_queries": combined_queries  # 返回每个平台的合并语句
    })


# ==================== 邮件配置管理 ====================

@app.route("/api/email/config", methods=["GET"])
def get_email_config():
    """获取邮件配置 - 仅返回必要字段"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    config = load_email_config()
    # 只返回必要字段，隐藏敏感信息
    safe_config = {
        "enabled": config.get("enabled", False),
        "recipients": config.get("recipients", [])
    }

    return jsonify({"success": True, "data": safe_config})


@app.route("/api/email/config", methods=["POST"])
def update_email_config():
    """更新邮件配置"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    config = load_email_config()

    # 更新配置
    if "enabled" in data:
        config["enabled"] = bool(data["enabled"])
    if "smtp_server" in data:
        config["smtp_server"] = data["smtp_server"]
    if "smtp_port" in data:
        config["smtp_port"] = int(data["smtp_port"])
    if "smtp_username" in data:
        config["smtp_username"] = data["smtp_username"]
    if "smtp_password" in data and data["smtp_password"] != "********":
        config["smtp_password"] = data["smtp_password"]
    if "use_ssl" in data:
        config["use_ssl"] = bool(data["use_ssl"])
    if "sender_name" in data:
        config["sender_name"] = data["sender_name"]

    save_email_config(config)
    return jsonify({"success": True, "message": "配置已更新"})


@app.route("/api/email/recipients", methods=["GET"])
def get_recipients():
    """获取收件人列表"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    config = load_email_config()
    return jsonify({"success": True, "data": config.get("recipients", [])})


@app.route("/api/email/recipients", methods=["POST"])
def add_recipient():
    """添加收件人"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    email = data.get("email", "").strip()

    if not email:
        return jsonify({"error": "邮箱地址不能为空"}), 400

    # 简单验证邮箱格式
    if "@" not in email or "." not in email:
        return jsonify({"error": "邮箱格式不正确"}), 400

    config = load_email_config()
    if "recipients" not in config:
        config["recipients"] = []

    if email in config["recipients"]:
        return jsonify({"error": "该邮箱已存在"}), 400

    config["recipients"].append(email)
    save_email_config(config)

    # 如果是第一个收件人，自动检测 SMTP 配置
    if len(config["recipients"]) == 1 and not config.get("smtp_server"):
        smtp_config = detect_smtp_config(email)
        if smtp_config:
            config["smtp_server"] = smtp_config["server"]
            config["smtp_port"] = smtp_config["port"]
            config["use_ssl"] = smtp_config["ssl"]
            save_email_config(config)

    return jsonify({"success": True, "message": "已添加", "data": config["recipients"]})


@app.route("/api/email/recipients/<email>", methods=["DELETE"])
def delete_recipient(email):
    """删除收件人"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    config = load_email_config()

    if email in config.get("recipients", []):
        config["recipients"].remove(email)
        save_email_config(config)

    return jsonify({"success": True, "message": "已删除", "data": config.get("recipients", [])})


@app.route("/api/email/test", methods=["POST"])
def test_email():
    """测试邮件配置"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json or {}
    target_email = data.get("email")

    if target_email:
        # 发送测试邮件到指定收件人
        config = load_email_config()
        if target_email not in config.get("recipients", []):
            return jsonify({"error": "该邮箱不在收件人列表中"}), 400

        # 临时修改收件人列表
        original_recipients = config.get("recipients", [])
        config["recipients"] = [target_email]
        save_email_config(config)

        result = test_email_config()

        # 恢复原始收件人列表
        config["recipients"] = original_recipients
        save_email_config(config)

        return jsonify(result)
    else:
        # 发送测试邮件到所有收件人
        result = test_email_config()
        return jsonify(result)


@app.route("/api/email/detect", methods=["POST"])
def detect_smtp():
    """根据邮箱自动检测 SMTP 配置"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    data = request.json
    email = data.get("email", "").strip()

    if not email:
        return jsonify({"error": "邮箱地址不能为空"}), 400

    smtp_config = detect_smtp_config(email)
    if smtp_config:
        return jsonify({
            "success": True,
            "data": {
                "smtp_server": smtp_config["server"],
                "smtp_port": smtp_config["port"],
                "use_ssl": smtp_config["ssl"]
            }
        })
    else:
        return jsonify({"success": False, "error": "无法自动检测 SMTP 配置，请手动输入"})


# ==================== 超级文件夹管理 ====================

def load_super_folders():
    """加载超级文件夹"""
    queries_data = load_queries()
    return queries_data.get("super_folders", [])


def save_super_folders(super_folders):
    """保存超级文件夹"""
    queries_data = load_queries()
    queries_data["super_folders"] = super_folders
    save_queries(queries_data)


@app.route("/api/super-folders", methods=["GET"])
def get_super_folders():
    """获取所有超级文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    queries_data = load_queries()
    super_folders = queries_data.get("super_folders", [])
    folders = queries_data.get("folders", [])

    # 统计每个超级文件夹中的子文件夹数量
    for sf in super_folders:
        sf["folder_count"] = len(sf.get("folder_ids", []))
        # 获取子文件夹信息
        sub_folders = []
        for fid in sf.get("folder_ids", []):
            for f in folders:
                if f.get("id") == fid:
                    sub_folders.append({"id": f["id"], "name": f["name"]})
                    break
        sf["sub_folders"] = sub_folders

    return jsonify({"success": True, "data": super_folders})


@app.route("/api/super-folders", methods=["POST"])
def create_super_folder():
    """创建超级文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    name = sanitize_input(data.get("name", ""))

    if not name:
        return jsonify({"error": "名称不能为空"}), 400

    queries_data = load_queries()
    if "super_folders" not in queries_data:
        queries_data["super_folders"] = []

    folder_id = generate_id()

    new_super_folder = {
        "id": folder_id,
        "name": name,
        "folder_ids": [],
        "created_at": str(int(time.time()))
    }

    queries_data["super_folders"].append(new_super_folder)
    save_queries(queries_data)

    return jsonify({"success": True, "message": "已创建", "data": new_super_folder})


@app.route("/api/super-folders/<sf_id>", methods=["PUT"])
def update_super_folder(sf_id):
    """更新超级文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    name = sanitize_input(data.get("name", ""))
    folder_ids = data.get("folder_ids")

    queries_data = load_queries()

    for sf in queries_data.get("super_folders", []):
        if sf.get("id") == sf_id:
            if name:
                sf["name"] = name
            if folder_ids is not None:
                sf["folder_ids"] = folder_ids
            break

    save_queries(queries_data)
    return jsonify({"success": True, "message": "已更新"})


@app.route("/api/super-folders/<sf_id>", methods=["DELETE"])
def delete_super_folder(sf_id):
    """删除超级文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    queries_data = load_queries()
    queries_data["super_folders"] = [sf for sf in queries_data.get("super_folders", []) if sf.get("id") != sf_id]
    save_queries(queries_data)

    return jsonify({"success": True, "message": "已删除"})


@app.route("/api/super-folders/<sf_id>/execute", methods=["POST"])
def execute_super_folder(sf_id):
    """执行超级文件夹中的所有子文件夹"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json or {}
    fetch_all = data.get("fetchAll", False)
    max_pages = data.get("maxPages", 10)
    size = data.get("size", 100)
    selected_platforms = data.get("platforms")

    queries_data = load_queries()

    # 获取超级文件夹
    super_folder = None
    for sf in queries_data.get("super_folders", []):
        if sf.get("id") == sf_id:
            super_folder = sf
            break

    if not super_folder:
        return jsonify({"error": "超级文件夹不存在"}), 404

    folder_ids = super_folder.get("folder_ids", [])
    if not folder_ids:
        return jsonify({"error": "超级文件夹中没有子文件夹"}), 400

    # 获取所有子文件夹的语句
    all_queries = []
    folder_names = []
    for fid in folder_ids:
        # 获取文件夹名称
        for f in queries_data.get("folders", []):
            if f.get("id") == fid:
                folder_names.append(f.get("name", "未知"))
                break

        # 获取文件夹中的语句
        folder_queries = [q for q in queries_data.get("queries", []) if q.get("folder_id") == fid]
        all_queries.extend(folder_queries)

    if not all_queries:
        return jsonify({"error": "子文件夹中没有语句"}), 400

    # 如果用户选择了平台，覆盖查询中保存的平台设置
    if selected_platforms:
        valid_platforms = ["fofa", "hunter", "quake"]
        valid_selected = [p for p in selected_platforms if p in valid_platforms]
        if valid_selected:
            for q in all_queries:
                q["platforms"] = valid_selected

    execution_log = [f"执行超级文件夹: {super_folder.get('name')}", f"包含文件夹: {', '.join(folder_names)}"]

    all_results, all_raw, all_errors, _, execution_log, combined_queries = _execute_queries(
        all_queries, fetch_all, max_pages, size, execution_log
    )

    return jsonify({
        "success": True,
        "super_folder_name": super_folder.get("name"),
        "total": len(all_results),
        "fetched": len(all_raw),
        "results": all_results,
        "errors": all_errors if all_errors else None,
        "execution_log": execution_log,
        "combined_queries": combined_queries
    })


# ==================== 定时任务管理 ====================

@app.route("/api/scheduler/config", methods=["GET"])
def get_scheduler_config():
    """获取定时任务配置"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    config = load_scheduler_config()
    return jsonify({"success": True, "data": config})


@app.route("/api/scheduler/config", methods=["POST"])
def update_scheduler_config():
    """更新定时任务配置"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    data = request.json
    config = load_scheduler_config()

    if "enabled" in data:
        config["enabled"] = bool(data["enabled"])
    if "schedule_time" in data:
        config["schedule_time"] = data["schedule_time"]
        config["next_run"] = calculate_next_run(data["schedule_time"])

    save_scheduler_config(config)

    # 更新调度器
    global scheduler
    if scheduler:
        if config["enabled"]:
            scheduler.start()
        else:
            scheduler.stop()

    return jsonify({"success": True, "message": "配置已更新"})


@app.route("/api/scheduler/trigger", methods=["POST"])
def trigger_scheduler():
    """立即触发定时任务"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    if not verify_csrf_token():
        return jsonify({"error": "CSRF Token 无效"}), 403

    global scheduler
    if scheduler:
        scheduler.trigger_now()
        return jsonify({"success": True, "message": "任务已触发"})
    else:
        return jsonify({"error": "调度器未初始化"}), 500


@app.route("/api/scheduler/history", methods=["GET"])
def get_scheduler_history():
    """获取执行历史"""
    if not verify_token():
        return jsonify({"error": "Token 无效"}), 401

    config = load_scheduler_config()
    return jsonify({"success": True, "data": config.get("execution_history", [])})


if __name__ == "__main__":
    init_apis()

    # 启动定时任务调度器
    scheduler = Scheduler(app)
    config = load_scheduler_config()
    if config.get("enabled"):
        scheduler.start()
        print(f"定时任务已启用，执行时间: {config.get('schedule_time', '08:00')}")

    with open("token.txt", "w") as f:
        f.write(ACCESS_TOKEN)

    print(f"Token 已保存到 token.txt")
    print(f"启动服务: http://0.0.0.0:8000")

    app.run(host="0.0.0.0", port=8000, debug=False)
