#!/usr/bin/env bash
# 一键发布到 GitHub：登录 -> 设置署名 -> 创建仓库 -> 推送
#
#   bash push.sh               仓库名 auditkit，公开
#   bash push.sh my-tool       自定义仓库名
#   PRIVATE=1 bash push.sh     建私有仓库
#
# 只做两件事需要你参与：浏览器里点一次 GitHub 授权；确认仓库名。
set -e
cd "$(dirname "$0")"

REPO="${1:-auditkit}"

if ! gh auth status >/dev/null 2>&1; then
    echo "首次使用：需要在浏览器里授权一次 GitHub 账号"
    echo "（如果没有图形界面，改用：gh auth login --with-token < token.txt）"
    gh auth login -h github.com -p https -w
fi

GH_USER="$(gh api user --jq .login)"
GH_ID="$(gh api user --jq .id)"
GH_EMAIL="${GH_ID}+${GH_USER}@users.noreply.github.com"

echo "已登录：$GH_USER"

# 用 GitHub 的 noreply 邮箱署名，不暴露真实邮箱
git config user.name "$GH_USER"
git config user.email "$GH_EMAIL"

# 把 README 里 badge 的占位符换成真实用户名
if grep -q "__GH_USER__" README.md 2>/dev/null; then
    sed -i.bak "s/__GH_USER__/${GH_USER}/g" README.md
    rm -f README.md.bak
    git add README.md
    echo "已把 README 徽章指向 $GH_USER/$REPO"
fi

git add -A
if git diff --cached --quiet; then
    git commit --amend --reset-author --no-edit
else
    git commit --amend --reset-author --no-edit
fi

VISIBILITY="--public"
if [ "${PRIVATE:-0}" = "1" ]; then
    VISIBILITY="--private"
fi

if gh repo view "${GH_USER}/${REPO}" >/dev/null 2>&1; then
    echo "远程仓库已存在，改为推送更新"
    git remote remove origin 2>/dev/null || true
    git remote add origin "https://github.com/${GH_USER}/${REPO}.git"
    git push -u origin main
else
    gh repo create "$REPO" "$VISIBILITY" --source=. --remote=origin --push \
        --description "多语言静态代码审计工具：83 条 OWASP/CWE 规则 + Python 污点分析 + 依赖漏洞扫描 + SARIF"
fi

echo
echo "完成：https://github.com/${GH_USER}/${REPO}"
echo "Actions 跑完后，徽章会自动亮起来。"
