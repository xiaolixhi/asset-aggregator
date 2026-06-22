"""
Quake API 调用模块
"""

import requests
import time
from typing import Dict, Optional


class QuakeAPI:
    """Quake API 调用类"""

    BASE_URL = "https://quake.360.net/api/v3/search/quake_service"

    def __init__(self, key: str):
        self.key = key
        self.last_request_time = 0
        self.min_interval = 1.5  # 最小请求间隔（秒）

    def _wait_for_rate_limit(self):
        """等待以满足速率限制"""
        now = time.time()
        elapsed = now - self.last_request_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self.last_request_time = time.time()

    def search(self, query: str, page: int = 1, size: int = 100) -> Optional[Dict]:
        """
        搜索 Quake

        Args:
            query: 搜索语句
            page: 页码
            size: 每页数量

        Returns:
            搜索结果字典
        """
        # 等待以满足速率限制
        self._wait_for_rate_limit()

        headers = {
            "X-QuakeToken": self.key,
            "Content-Type": "application/json"
        }

        params = {
            "query": query,
            "size": size,
            "latest": True
        }

        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = requests.post(self.BASE_URL, json=params, headers=headers, timeout=30)

                # 检查是否触发速率限制
                if response.status_code == 429 or "过于频繁" in response.text:
                    if attempt < max_retries - 1:
                        wait_time = (attempt + 1) * 3  # 递增等待时间
                        time.sleep(wait_time)
                        continue
                    return {"error": "调用API过于频繁，请稍后再试"}

                # 检查响应状态
                if response.status_code != 200:
                    return {"error": f"HTTP {response.status_code}: {response.text[:200]}"}

                # 尝试解析 JSON
                try:
                    data = response.json()
                except Exception as e:
                    return {"error": f"JSON 解析失败: {response.text[:200]}"}

                if data.get("code") != 0:
                    error_msg = data.get("message", "Unknown error")
                    if "过于频繁" in error_msg:
                        if attempt < max_retries - 1:
                            wait_time = (attempt + 1) * 3
                            time.sleep(wait_time)
                            continue
                    return {"error": error_msg}

                results = []
                for item in data.get("data", []):
                    # 提取标题
                    title = ""
                    if item.get("service") and item["service"].get("http"):
                        title = item["service"]["http"].get("title", "")

                    results.append([
                        item.get("ip", ""),
                        item.get("port", ""),
                        item.get("domain", ""),
                        title,
                        item.get("service", {}).get("name", ""),
                        item.get("banner", "")
                    ])

                return {
                    "total": data.get("meta", {}).get("pagination", {}).get("total", 0),
                    "results": results
                }
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue
                return {"error": str(e)}
