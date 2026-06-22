# 资产聚合平台

整合 FOFA、Hunter、Quake 三个资产测绘平台的聚合搜索工具。

## 功能特性

- 多平台聚合搜索（FOFA、Hunter、Quake）
- Token 认证（服务器端自动生成）
- 排除管理（按标题、IP、域名排除）
- 持久化排除记录
- 搜索结果导出 CSV

## 安装

```bash
cd /mnt/asset-aggregator
pip install -r requirements.txt
```

## 配置

### 获取 API Key

| 平台 | 获取地址 |
|------|----------|
| FOFA | https://fofa.info/personalCenter |
| Hunter | https://hunter.qianxin.com/userInfo |
| Quake | https://quake.360.net/quake/#/user/info |

### 设置环境变量

```bash
# FOFA
export FOFA_EMAIL="your-email@example.com"
export FOFA_KEY="your-fofa-api-key"

# Hunter
export HUNTER_KEY="your-hunter-api-key"

# Quake
export QUAKE_KEY="your-quake-api-key"
```

或复制 `config.example.sh` 并修改：

```bash
cp config.example.sh config.sh
# 编辑 config.sh 填入真实的 API Key
source config.sh
```

## 启动

```bash
python app.py
```

启动后会显示：
```
============================================================
访问 Token: xK9mP2vL5nQ8wR3tY6uI1oA4sD7fG0hJ
============================================================

Token 已保存到 token.txt
启动服务: http://0.0.0.0:8000
```

## 使用

1. 访问 `http://your-server:8000`
2. 输入 Token 登录
3. 输入搜索语句开始搜索
4. 点击"排除"按钮排除无关资产
5. 排除记录永久保存，下次自动过滤

## 搜索语法示例

- FOFA: `domain="example.com"`
- Hunter: `domain="example.com"`
- Quake: `domain: "example.com"`

## 目录结构

```
asset-aggregator/
├── app.py              # 主应用
├── config.py           # 配置文件
├── api/
│   ├── __init__.py
│   ├── fofa.py         # FOFA API
│   ├── hunter.py       # Hunter API
│   └── quake.py        # Quake API
├── templates/
│   ├── auth.html       # 认证页面
│   └── index.html      # 主页面
├── requirements.txt    # 依赖
├── excluded.json       # 排除记录（自动生成）
└── token.txt           # 访问 Token（自动生成）
```
