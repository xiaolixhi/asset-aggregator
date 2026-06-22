#!/bin/bash
# 配置检查脚本

echo "=========================================="
echo "  资产聚合平台 - 配置检查"
echo "=========================================="
echo ""

# 检查 FOFA
if [ -n "$FOFA_EMAIL" ] && [ -n "$FOFA_KEY" ]; then
    echo "[OK] FOFA 配置完整"
    echo "     邮箱: $FOFA_EMAIL"
    echo "     Key: ${FOFA_KEY:0:10}..."
else
    echo "[错误] FOFA 配置不完整"
    echo "     请设置: export FOFA_EMAIL=your-email"
    echo "     请设置: export FOFA_KEY=your-key"
fi

echo ""

# 检查 Hunter
if [ -n "$HUNTER_KEY" ]; then
    echo "[OK] Hunter 配置完整"
    echo "     Key: ${HUNTER_KEY:0:10}..."
else
    echo "[错误] Hunter 未配置"
    echo "     请设置: export HUNTER_KEY=your-key"
fi

echo ""

# 检查 Quake
if [ -n "$QUAKE_KEY" ]; then
    echo "[OK] Quake 配置完整"
    echo "     Key: ${QUAKE_KEY:0:10}..."
else
    echo "[错误] Quake 未配置"
    echo "     请设置: export QUAKE_KEY=your-key"
fi

echo ""
echo "=========================================="
echo "  配置检查完成"
echo "=========================================="
