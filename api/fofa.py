"""
FOFA API 调用模块
"""

import requests
import base64
import time
from typing import List, Dict, Optional


class FofaAPI:
    """FOFA API 调用类"""

    BASE_URL = "https://fofa.info/api/v1/search/all"

    def __init__(self, email: str, key: str):
        self.email = email
        self.key = key
        self.last_request_time = 0
        self.min_interval = 1.0  # 最小请求间隔（秒）

    def _wait_for_rate_limit(self):
        """等待以满足速率限制"""
        now = time.time()
        elapsed = now - self.last_request_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self.last_request_time = time.time()

    def search(self, query: str, page: int = 1, size: int = 100) -> Optional[Dict]:
        """
        搜索 FOFA

        Args:
            query: 搜索语句
            page: 页码
            size: 每页数量

        Returns:
            搜索结果字典
        """
        # 等待以满足速率限制
        self._wait_for_rate_limit()

        # Base64 编码查询语句
        qbase64 = base64.b64encode(query.encode()).decode()

        params = {
            "email": self.email,
            "key": self.key,
            "qbase64": qbase64,
            "page": page,
            "size": size,
            "fields": "ip,port,host,protocol,domain,title,server,banner"
        }

        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = requests.get(self.BASE_URL, params=params, timeout=30)
                data = response.json()

                # 检查是否触发速率限制
                if data.get("error") and "45012" in str(data.get("errmsg", "")):
                    if attempt < max_retries - 1:
                        wait_time = (attempt + 1) * 3  # 递增等待时间
                        time.sleep(wait_time)
                        continue
                    return {"error": "请求速度过快，请稍后再试"}

                if data.get("error"):
                    return {"error": data["errmsg"]}

                return {
                    "total": data.get("size", 0),
                    "results": data.get("results", [])
                }
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue
                return {"error": str(e)}
