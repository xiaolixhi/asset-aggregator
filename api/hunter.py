"""
Hunter API 调用模块
"""

import requests
import base64
import time
from typing import Dict, Optional


class HunterAPI:
    """Hunter API 调用类"""

    BASE_URL = "https://hunter.qianxin.com/openApi/search"

    def __init__(self, key: str):
        self.key = key
        self.last_request_time = 0
        self.min_interval = 3.0  # Hunter 限制较严格，间隔 3 秒

    def _wait_for_rate_limit(self):
        """等待以满足速率限制"""
        now = time.time()
        elapsed = now - self.last_request_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self.last_request_time = time.time()

    def search(self, query: str, page: int = 1, page_size: int = 100, is_web: int = 1) -> Optional[Dict]:
        """
        搜索 Hunter

        Args:
            query: 搜索语句
            page: 页码
            page_size: 每页数量
            is_web: 是否 Web 资产 (1=Web, 2=非Web, 3=全部)

        Returns:
            搜索结果字典
        """
        # 等待以满足速率限制
        self._wait_for_rate_limit()

        # URLBase64 编码查询语句
        query_base64 = base64.urlsafe_b64encode(query.encode()).decode()

        params = {
            "api-key": self.key,
            "search": query_base64,
            "page": page,
            "page_size": page_size,
            "is_web": is_web
        }

        # 添加 XFF 头绕过 IP 限制
        headers = {
            "X-Forwarded-For": "114.114.114.114",
            "X-Real-IP": "114.114.114.114",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }

        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = requests.get(self.BASE_URL, params=params, headers=headers, timeout=30)

                # 检查是否触发速率限制
                if response.status_code == 429 or "请求太多" in response.text or "稍后再试" in response.text:
                    if attempt < max_retries - 1:
                        wait_time = (attempt + 1) * 10  # 递增等待时间：10秒、20秒、30秒
                        print(f"[Hunter] 触发频率限制，等待 {wait_time} 秒后重试...")
                        time.sleep(wait_time)
                        continue
                    return {"error": "请求太多啦，稍后再试试"}

                # 检查响应状态
                if response.status_code != 200:
                    return {"error": f"HTTP {response.status_code}: {response.text[:200]}"}

                # 尝试解析 JSON
                try:
                    data = response.json()
                except Exception as e:
                    return {"error": f"JSON 解析失败: {response.text[:200]}"}

                if data.get("code") != 200:
                    error_msg = data.get("message", "Unknown error")
                    if "请求太多" in error_msg or "稍后再试" in error_msg:
                        if attempt < max_retries - 1:
                            wait_time = (attempt + 1) * 10
                            print(f"[Hunter] 触发频率限制，等待 {wait_time} 秒后重试...")
                            time.sleep(wait_time)
                            continue
                    return {"error": error_msg}

                results = []
                # 安全获取数据列表
                data_obj = data.get("data") or {}
                items = data_obj.get("arr") or []

                for item in items:
                    # 安全提取组件名称
                    component_str = ""
                    try:
                        components = item.get("component") or []
                        if isinstance(components, list):
                            names = [c.get("name", "") for c in components if isinstance(c, dict) and c.get("name")]
                            component_str = ", ".join(names)
                    except Exception:
                        component_str = ""

                    results.append([
                        item.get("ip", ""),
                        item.get("port", ""),
                        item.get("domain", ""),
                        item.get("web_title", ""),
                        item.get("protocol", ""),
                        component_str
                    ])

                return {
                    "total": (data_obj.get("total") or 0),
                    "results": results
                }
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(5)
                    continue
                return {"error": str(e)}
