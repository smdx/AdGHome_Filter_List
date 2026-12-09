#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PCDN 规则合并、格式转换与去重脚本（适用于 GitHub Actions）

主要特性：
1. 网络请求带自动重试机制，降低单次瞬时失败导致整源规则丢失的概率。
2. 支持常见代理/Hosts 规则转换为 AdGuard Home / AdBlock 规则（如 DOMAIN-SUFFIX,d.kugou.com,REJECT -> ||d.kugou.com^）。
3. 严格按「自定义规则」->「各合并源按配置顺序」排列，源内保留原始行顺序与注释。
4. 跨全部源进行去重（同时兼顾自定义规则），尽量保留首次出现的原排列与注释。
"""

import re
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ==============================================================================
# 一、基础配置区（按需修改）
# ==============================================================================

# 输出文件路径
OUTPUT_FILE = "AdGHome-PCDN.txt"

# 自定义规则区块标记（用于从已有输出文件中保留历史自定义规则）
CUSTOM_START_MARKERS = {"# === 自定义规则 ===", "### 自定义规则 ###"}
MERGE_START_MARKERS = {"# === 合并规则 ===", "### 合并规则 ###"}

# 若首次运行或文件中尚无自定义规则，可在此预置默认自定义规则（支持正则、AdGuard 语法、注释）
DEFAULT_CUSTOM_LINES = [
    # "/.*pcdn.*\\.(com|net|cn)$/",
    # "/.*cdn.*p2p.*\\.(com|net|cn)$/",
]

# 合并源列表：严格按照此列表顺序依次抓取、转换、去重并输出
SOURCE_URLS = [
    "https://raw.githubusercontent.com/Womsxd/MyAdBlockRules/refs/heads/master/p2pcdnblock.txt",
    "https://raw.githubusercontent.com/4fuu/AdGuard-Home-PCDN/refs/heads/main/ban.txt",
    "https://raw.githubusercontent.com/daboq11/ban-pcdn/refs/heads/main/Ban-pcdn.txt",
    "https://raw.githubusercontent.com/743859910/OpenHosts/refs/heads/master/Block_PCDN_Domain.txt",
    "https://raw.githubusercontent.com/JunerLee/bili-pcdn-rules/refs/heads/main/adguard-bili-pcdn.txt",
    "https://cdn.jsdelivr.net/gh/susetao/PCDNFilter-CHN-@main/PCDNFilter.txt",
    "https://thhbdd.github.io/Block-pcdn-domains/ban.txt",
]

# 格式转换开关（可根据需要关闭某类转换）
ENABLE_RULE_CONVERSION = True       # 是否启用规则格式转换
CONVERT_DOMAIN_SUFFIX = True        # DOMAIN-SUFFIX,example.com,REJECT -> ||example.com^
CONVERT_DOMAIN_EXACT = True         # DOMAIN,example.com,REJECT -> ||example.com^
CONVERT_DOMAIN_KEYWORD = False      # DOMAIN-KEYWORD,pcdn,REJECT -> *pcdn*（默认关闭，关键词误杀风险较高，按需开启）
CONVERT_HOSTS_LINES = True          # 0.0.0.0 / 127.0.0.1 domain.com -> ||domain.com^

# 注释去重策略：
# - False（推荐）：只对连续或完全相同的特定注释做适度去重，避免误删不同源中同名的分段注释
# - True：全局相同注释只保留第一处
DEDUP_COMMENTS_GLOBALLY = False


# ==============================================================================
# 二、网络下载模块（带重试机制）
# ==============================================================================

def build_http_session(retries: int = 3, backoff_factor: float = 1.5) -> requests.Session:
    """构建带重试策略的 requests Session，提升 GitHub Actions 网络稳定性。"""
    session = requests.Session()
    retry_strategy = Retry(
        total=retries,
        connect=retries,
        read=retries,
        status=retries,
        backoff_factor=backoff_factor,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; PCDN-Filter-Merger/2.0)"
    })
    return session


def download_url(session: requests.Session, url: str, timeout: int = 30) -> str:
    """下载单个规则源文本；失败时打印明显警告并返回空字符串。"""
    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
        # 显式按 utf-8 解码（若失败则回退 apparent_encoding），避免乱码
        resp.encoding = resp.encoding or "utf-8"
        try:
            return resp.content.decode("utf-8")
        except UnicodeDecodeError:
            return resp.content.decode(resp.apparent_encoding or "utf-8", errors="replace")
    except Exception as exc:
        print(f"[WARN] 下载失败，已跳过该源 -> {url} | 原因: {exc}")
        return ""


# ==============================================================================
# 三、规则识别、格式转换与标准化模块
# ==============================================================================

def is_comment_line(line: str) -> bool:
    """判断是否为注释行（支持 #、!、// 开头）。"""
    s = line.strip()
    return s.startswith("#") or s.startswith("!") or s.startswith("//")


def is_valid_domain(domain: str) -> bool:
    """简单校验域名合法性，避免把无效字符串转成规则。"""
    domain = domain.strip().strip(".").lower()
    if not domain or len(domain) > 253:
        return False
    return bool(re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", domain))


def convert_rule_format(line: str) -> str:
    """
    将其他常见规则格式转换为 AdGuard Home / AdBlock 规则格式。
    示例：
      - DOMAIN-SUFFIX,d.kugou.com,REJECT      -> ||d.kugou.com^
      - DOMAIN,app.example.com,REJECT       -> ||app.example.com^
      - DOMAIN-KEYWORD,pcdn,REJECT          -> *pcdn*（需开启 CONVERT_DOMAIN_KEYWORD）
      - 0.0.0.0 pcdn.example.com            -> ||pcdn.example.com^
      - 127.0.0.1 pcdn.example.com          -> ||pcdn.example.com^
    若不匹配转换模式，则原样返回（去除首尾多余空白）。
    """
    raw = line.strip()
    if not raw or not ENABLE_RULE_CONVERSION:
        return raw

    # 剥离行尾可能存在的行内注释（仅针对非正则、非 AdGuard 规则）
    # 注意：正则规则以 '/' 开头且以 '/' 或 '/$' 结尾，绝不能用 '#' 截断以免破坏正则
    if not raw.startswith("/") and not raw.startswith("||") and not raw.startswith("@@"):
        if " #" in raw:
            raw = raw.split(" #", 1)[0].strip()

    # 1. 处理 Clash / Surge 风格规则：TYPE,VALUE[,POLICY][,no-resolve...]
    if "," in raw and not raw.startswith("/") and not raw.startswith("||") and not raw.startswith("@@"):
        parts = [p.strip() for p in raw.split(",")]
        rule_type = parts[0].upper()
        rule_val = parts[1] if len(parts) > 1 else ""
        # 可选策略字段（如 REJECT / DIRECT / PROXY 等）；若存在明确策略且非 REJECT，则跳过转换以免误拦放行规则
        policy = parts[2].upper() if len(parts) > 2 else "REJECT"

        if rule_type == "DOMAIN-SUFFIX" and CONVERT_DOMAIN_SUFFIX:
            if policy in ("REJECT", "DROP", "BLOCK", "") and is_valid_domain(rule_val):
                return f"||{rule_val.lower()}^"

        elif rule_type == "DOMAIN" and CONVERT_DOMAIN_EXACT:
            if policy in ("REJECT", "DROP", "BLOCK", "") and is_valid_domain(rule_val):
                return f"||{rule_val.lower()}^"

        elif rule_type == "DOMAIN-KEYWORD" and CONVERT_DOMAIN_KEYWORD:
            if policy in ("REJECT", "DROP", "BLOCK", "") and rule_val:
                return f"*{rule_val}*"

    # 2. 处理 Hosts 风格规则：0.0.0.0 domain.com 或 127.0.0.1 domain.com
    if CONVERT_HOSTS_LINES and not raw.startswith("/") and not raw.startswith("||") and not raw.startswith("@@"):
        hosts_match = re.match(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+([A-Za-z0-9.-]+)(?:\s+.*)?$", raw)
        if hosts_match:
            host = hosts_match.group(1).strip().lower()
            if host not in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback") and is_valid_domain(host):
                return f"||{host}^"

    return raw


def normalize_rule_for_dedup(rule: str) -> str:
    """
    生成用于去重比对的标准化键（Key）：
    - 正则规则（如 /.*pcdn.*\.(com|net|cn)$/）保留完整表达式，不做大小写破坏性改写（仅去除首尾空白及内部多余连续空格，若非正则）
    - 普通域名/AdGuard 规则统一去除多余空白，避免因空格差异导致重复
    """
    s = rule.strip()
    # 正则规则严格保留原样，防止误改元字符或量词
    if s.startswith("/") and ("/" in s[1:]):
        return s
    return re.sub(r"\s+", " ", s)


# ==============================================================================
# 四、读取现有文件中的自定义规则
# ==============================================================================

def load_existing_custom_lines(file_path: str) -> list[str]:
    """
    从已存在的输出文件中提取「自定义规则」区块内容（保留原样行与注释）。
    若文件不存在或无自定义规则区块，则返回 DEFAULT_CUSTOM_LINES 的副本。
    """
    path = Path(file_path)
    if not path.exists():
        return list(DEFAULT_CUSTOM_LINES)

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        print(f"[WARN] 读取现有文件 {file_path} 失败: {exc}")
        return list(DEFAULT_CUSTOM_LINES)

    extracted: list[str] = []
    in_custom = False

    for line in lines:
        stripped = line.strip()
        if not in_custom:
            if stripped in CUSTOM_START_MARKERS:
                in_custom = True
            continue
        else:
            if stripped in MERGE_START_MARKERS:
                break
            extracted.append(line.rstrip("\r\n"))

    # 去除首尾多余空行
    while extracted and not extracted[0].strip():
        extracted.pop(0)
    while extracted and not extracted[-1].strip():
        extracted.pop()

    # 若原文件未找到自定义规则内容，则回退到默认自定义规则
    if not extracted and DEFAULT_CUSTOM_LINES:
        return list(DEFAULT_CUSTOM_LINES)

    return extracted


# ==============================================================================
# 五、主流程：合并、转换、去重与输出
# ==============================================================================

def process_filter_lists() -> None:
    session = build_http_session(retries=3, backoff_factor=1.5)

    # 1. 获取自定义规则（放最前）
    custom_lines = load_existing_custom_lines(OUTPUT_FILE)

    # 全局已见规则集合（跨自定义规则 + 所有合并源去重）
    seen_rules: set[str] = set()
    seen_comments_global: set[str] = set()
    last_comment_text: str = ""

    # 先把自定义规则中的有效规则登记到 seen_rules，避免后续合并源重复输出相同规则
    normalized_custom_lines: list[str] = []
    for line in custom_lines:
        stripped = line.strip()
        if not stripped:
            normalized_custom_lines.append("")
            continue
        if is_comment_line(stripped):
            normalized_custom_lines.append(line)
            continue
        converted = convert_rule_format(stripped)
        rule_key = normalize_rule_for_dedup(converted)
        if rule_key not in seen_rules:
            seen_rules.add(rule_key)
            normalized_custom_lines.append(converted)

    # 2. 组装文件头
    # GitHub Actions 默认 UTC 时间，这里附带北京时间（UTC+8）方便查看
    now_utc = datetime.now(timezone.utc)
    now_cst = now_utc.astimezone(timezone(timedelta(hours=8)))
    update_time_str = f"{now_cst.strftime('%Y-%m-%d %H:%M:%S')} (UTC+8) / {now_utc.strftime('%Y-%m-%d %H:%M:%S')} (UTC)"

    output_lines: list[str] = [
        "# PCDN Filter List",
        "# 合并自多个公开规则源，并支持自动格式转换与全源去重",
        f"# 更新时间: {update_time_str}",
        "# 规则源顺序:",
    ]
    for idx, u in enumerate(SOURCE_URLS, start=1):
        output_lines.append(f"#   {idx}. {u}")
    output_lines.append("#")
    output_lines.append("# 说明：'### 自定义规则 ###' 区块内的内容会在更新时保留；请勿随意删除区块标记。")
    output_lines.append("")

    # 3. 写入自定义规则区块
    output_lines.append("### 自定义规则 ###")
    if normalized_custom_lines:
        output_lines.extend(normalized_custom_lines)
    else:
        output_lines.append("# （暂无自定义规则）")
    output_lines.append("")

    # 4. 按顺序抓取并合并各个规则源（保留原排列与注释，跨全部源去重）
    output_lines.append("### 合并规则 ###")
    merged_rule_count = 0
    success_source_count = 0

    for idx, url in enumerate(SOURCE_URLS, start=1):
        print(f"[INFO] ({idx}/{len(SOURCE_URLS)}) 正在处理源: {url}")
        content = download_url(session, url)
        if not content:
            # 即使某个源下载失败，也保留源标记注释，方便排查
            output_lines.append(f"# [源 {idx} 下载失败/为空]: {url}")
            output_lines.append("")
            continue

        success_source_count += 1
        output_lines.append(f"# [源 {idx} 开始]: {url}")
        last_comment_text = ""

        for raw_line in content.splitlines():
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()

            # 空行：暂存或适度保留，后续写入时会合并连续空行
            if not stripped:
                output_lines.append("")
                last_comment_text = ""
                continue

            # 注释行：保留原位置与原排列
            if is_comment_line(stripped):
                comment_key = re.sub(r"\s+", " ", stripped)
                if DEDUP_COMMENTS_GLOBALLY:
                    if comment_key not in seen_comments_global:
                        seen_comments_global.add(comment_key)
                        output_lines.append(line)
                else:
                    # 避免紧邻的完全相同注释重复出现
                    if comment_key != last_comment_text:
                        output_lines.append(line)
                        last_comment_text = comment_key
                continue

            # 规则行：先做格式转换，再做全源去重
            converted_rule = convert_rule_format(stripped)
            if not converted_rule:
                continue

            rule_key = normalize_rule_for_dedup(converted_rule)
            if rule_key not in seen_rules:
                seen_rules.add(rule_key)
                output_lines.append(converted_rule)
                merged_rule_count += 1
                last_comment_text = ""

        output_lines.append(f"# [源 {idx} 结束]: {url}")
        output_lines.append("")

    # 5. 写入输出文件（清理连续多余空行，保证文件整洁）
    out_path = Path(OUTPUT_FILE)
    with out_path.open("w", encoding="utf-8", newline="\n") as f:
        prev_was_empty = False
        for line in output_lines:
            is_empty = not line.strip()
            if is_empty:
                if not prev_was_empty:
                    f.write("\n")
                prev_was_empty = True
            else:
                f.write(line + "\n")
                prev_was_empty = False

    total_unique_rules = len(seen_rules)
    print(f"[DONE] 已保存至 {OUTPUT_FILE}")
    print(f"[STATS] 成功源数量: {success_source_count}/{len(SOURCE_URLS)} | 新增合并规则: {merged_rule_count} | 全量去重后总规则数: {total_unique_rules}")


if __name__ == "__main__":
    process_filter_lists()