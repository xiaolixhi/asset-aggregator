#!/bin/bash
# 启动脚本

# 检查环境变量
if [ -z "$FOFA_EMAIL" ] || [ -z "$FOFA_KEY" ]; then
    echo "警告: FOFA 环境变量未设置"
fi

if [ -z "$HUNTER_KEY" ]; then
    echo "警告: HUNTER_KEY 未设置"
fi

if [ -z "$QUAKE_KEY" ]; then
    echo "警告: QUAKE_KEY 未设置"
fi

# 停止已有进程
pkill -f "python3 app.py" 2>/dev/null
sleep 1

# 启动应用
echo "启动资产聚合平台..."
python3 app.py
