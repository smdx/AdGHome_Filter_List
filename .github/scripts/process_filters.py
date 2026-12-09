#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PCDN 规则合并、格式转换、全局去重与分组排序脚本（适用于 GitHub Actions）
输出文件：AdGHome-PCDN.txt
"""

import re
from datetime import datetime, timezone, timedelta
from collections import defaultdict
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


# ==============================================================================
# 基础配置区（按需修改）
# ==============================================================================

# 输出文件名
OUTPUT_FILE = "AdGHome-PCDN.txt"

# 订阅源列表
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
ENABLE_RULE_CONVERSION = True       # 总开关：是否启用规则格式转换
CONVERT_DOMAIN_SUFFIX = True        # DOMAIN-SUFFIX,example.com,REJECT -> ||example.com^
CONVERT_DOMAIN_EXACT = True         # DOMAIN,example.com,REJECT -> ||example.com^
CONVERT_DOMAIN_KEYWORD = False      # DOMAIN-KEYWORD,pcdn,REJECT -> *pcdn*（默认关闭，关键词误杀风险较高，按需开启）
CONVERT_HOSTS_LINES = True          # 0.0.0.0 / 127.0.0.1 domain.com -> ||domain.com^
CONVERT_BARE_DOMAINS = True         # 纯域名行 example.com -> ||example.com^

# 注释去重策略：
# - False（推荐）：只对相邻连续重复、或同源内重复的注释去重，避免误删不同源中同名的分段注释（如多个源都有 "# Bilibili"）
# - True：全局所有源中完全相同的注释只保留第一处
DEDUP_COMMENTS_GLOBALLY = False

# 是否保留所有源中的注释行（设为 False 则只输出规则，丢弃源文件中的普通注释）
KEEP_SOURCE_COMMENTS = True

# 域名/对象分组配置（按字典顺序在最终文件中分区输出）：
# key 为分组名称（也会作为分组标题注释输出），value 为匹配关键词列表（不区分大小写）。
# 规则或注释只要命中任一关键词，就会归入对应分组集中排列；未命中任何分组的会统一放入末尾「其他未分组规则」。
DOMAIN_GROUPS = {
    "Bilibili": ["bilibili", "bili", "hdslb", "bilivideo", "b23.tv"],
    "xiaohongshu": ["xiaohongshu", "xhscdn", "xhslink"],
    "qq": ["qq.com", "qpic.cn", "qlogo.cn", "gtimg.cn", "weiyun", "tenpay", "qqmail", "qq"],
    "douyucdn": ["douyucdn", "douyu.com", "douyu"],
    "kugou": ["kugou", "kgimg", "kggstatic"],
    "douyin_tiktok": ["douyin", "iesdouyin", "toutiao", "pstatp", "snssdk", "byteimg", "bytedance", "tiktok"],
    "kuaishou": ["kuaishou", "yximgs", "gifshow"],
    "iqiyi": ["iqiyi", "qiyipic", "71.am"],
    "youku_ali": ["youku", "ykimg", "alicdn", "aliyuncs", "taobao", "tmall"],
    "mgtv": ["mgtv", "hunantv", "imgo.tv"],
    "baidu": ["baidu", "bdstatic", "bcebos"],
    "wechat": ["wechat", "weixin", "qlogo"],
    "p2p_general": ["p2p", "pcdn"],
}

# 默认内置自定义规则（可选）：
# 除读取现有 AdGHome-PCDN.txt 中的「自定义规则」区块外，也可在此处写死常驻自定义规则
DEFAULT_CUSTOM_RULES = [
    # "! 在此补充默认自定义规则"
]

# 网络请求重试配置（适配 GitHub Actions 环境）
REQUEST_TIMEOUT = 30
REQUEST_RETRIES = 3


# ==============================================================================
# 工具函数区（一般无需修改）
# ==============================================================================

def create_retry_session(retries: int = REQUEST_RETRIES, backoff_factor: float = 1.5) -> requests.Session:
    """创建带自动重试机制的 HTTP Session"""
    session = requests.Session()
    retry = Retry(
        total=retries,
        read=retries,
        connect=retries,
        backoff_factor=backoff_factor,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET"]),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; PCDN-Filter-Merger/2.1)"
    })
    return session


def download_url(session: requests.Session, url: str) -> str:
    """下载单个规则源文本，失败时打印警告并返回空字符串"""
    try:
        resp = session.get(url, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        resp.encoding = resp.apparent_encoding or "utf-8"
        return resp.text
    except Exception as exc:
        print(f"[WARN] 下载失败，已跳过: {url} -> {exc}")
        return ""


def get_beijing_time_str() -> str:
    """获取北京时间（UTC+8）字符串"""
    tz_cn = timezone(timedelta(hours=8))
    return datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S")


def is_regex_rule(rule: str) -> bool:
    """
    判断是否为正则表达式规则，例如：
      /.*pcdn.*\.(com|net|cn)$/
      /.*cdn.*p2p.*\.(com|net|cn)$/
    正则规则必须原样保留，不做大小写改写或格式转换，防止正则失效。
    """
    s = rule.strip()
    if not s.startswith("/"):
        return False
    return bool(re.search(r"/(\$|[a-zA-Z]*)$", s[1:]))


def is_comment_line(line: str) -> bool:
    """
    判断是否为注释行（# 或 ! 开头，或非正则的 // 开头）。
    会优先排除以 / 开头且以 / 或 /$ 结尾的正则规则。
    """
    s = line.strip()
    if not s:
        return False
    if is_regex_rule(s):
        return False
    if s.startswith("#") or s.startswith("!"):
        return True
    if s.startswith("//"):
        return True
    return False


def convert_rule_format(line: str) -> str | None:
    """
    按基础配置区的开关执行规则格式转换，统一为 AdGuard Home / Adblock 语法。
    返回 None 表示该行规则类型被配置为跳过（例如关闭了 DOMAIN-KEYWORD 转换时的关键词规则）。
    """
    s = line.strip()
    if not s:
        return None

    # 1. 白名单规则（@@开头）与正则规则（/.../）始终原样保留
    if s.startswith("@@") or is_regex_rule(s):
        return s

    # 未开启格式转换总开关时，直接返回原行
    if not ENABLE_RULE_CONVERSION:
        return s

    # 2. Clash / Surge / Shadowrocket 规则转换
    # 2a. DOMAIN-SUFFIX / HOST-SUFFIX
    m_suffix = re.match(
        r"^(?:DOMAIN-SUFFIX|HOST-SUFFIX)\s*,\s*([^,\s]+)(?:\s*,.*)?$",
        s,
        flags=re.IGNORECASE,
    )
    if m_suffix:
        if not CONVERT_DOMAIN_SUFFIX:
            return None
        domain = m_suffix.group(1).strip().lstrip("*.").lower()
        return f"||{domain}^" if domain else None

    # 2b. DOMAIN / HOST（精确域名）
    m_exact = re.match(
        r"^(?:DOMAIN|HOST)\s*,\s*([^,\s]+)(?:\s*,.*)?$",
        s,
        flags=re.IGNORECASE,
    )
    if m_exact:
        if not CONVERT_DOMAIN_EXACT:
            return None
        domain = m_exact.group(1).strip().lstrip("*.").lower()
        return f"||{domain}^" if domain else None

    # 2c. DOMAIN-KEYWORD（关键词规则，受 CONVERT_DOMAIN_KEYWORD 开关控制）
    m_kw = re.match(
        r"^DOMAIN-KEYWORD\s*,\s*([^,\s]+)(?:\s*,.*)?$",
        s,
        flags=re.IGNORECASE,
    )
    if m_kw:
        if not CONVERT_DOMAIN_KEYWORD:
            return None
        kw = m_kw.group(1).strip().lower()
        return f"*{kw}*" if kw else None

    # 3. Hosts 格式：0.0.0.0 d.kugou.com / 127.0.0.1 d.kugou.com
    m_hosts = re.match(
        r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1|::)\s+([A-Za-z0-9.-]+)(?:\s+#.*)?$",
        s,
    )
    if m_hosts:
        if not CONVERT_HOSTS_LINES:
            return None
        domain = m_hosts.group(1).strip().lstrip("*.").lower()
        if domain and domain not in ("localhost", "localhost.localdomain", "broadcasthost"):
            return f"||{domain}^"
        return None

    # 4. 已经是 Adblock / AdGuard 规则（如 ||d.kugou.com^、|http://...）
    if s.startswith("||") or s.startswith("|"):
        return s

    # 5. 纯域名行（如 d.kugou.com）
    if CONVERT_BARE_DOMAINS and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", s):
        return f"||{s.lower()}^"

    # 6. 其他语法规则（如通配符 *pcdn*.com、元素规则等）原样保留，避免误删
    return s


def dedup_key_for_rule(rule: str) -> str:
    """
    生成规则去重键：
    - 正则规则严格按原字符串区分（防止大小写或特殊符号差异导致正则语义改变）
    - 普通规则忽略大小写和多余空格去重
    """
    s = rule.strip()
    if is_regex_rule(s):
        return s
    return re.sub(r"\s+", " ", s).lower()


def match_group(text: str) -> str | None:
    """根据 DOMAIN_GROUPS 配置匹配文本所属的对象分组"""
    lower_text = text.lower()
    for group_name, keywords in DOMAIN_GROUPS.items():
        for kw in keywords:
            if kw.lower() in lower_text:
                return group_name
    return None


def load_existing_custom_rules(filepath: str) -> list[str]:
    """从现有输出文件中提取「自定义规则」区块，防止每次更新覆盖丢失"""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return []

    custom_lines: list[str] = []
    in_custom = False
    start_markers = {"# === 自定义规则 ===", "### 自定义规则 ###"}
    stop_markers = {"# === 合并规则 ===", "### 合并规则 ###"}

    for raw in lines:
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not in_custom:
            if stripped in start_markers:
                in_custom = True
        else:
            if stripped in stop_markers:
                break
            custom_lines.append(line)

    while custom_lines and not custom_lines[0].strip():
        custom_lines.pop(0)
    while custom_lines and not custom_lines[-1].strip():
        custom_lines.pop()

    return custom_lines


# ==============================================================================
# 主处理流程
# ==============================================================================

def process_filter_lists() -> None:
    session = create_retry_session()

    # ---------- 1. 处理自定义规则区块 ----------
    existing_custom = load_existing_custom_rules(OUTPUT_FILE)
    merged_custom: list[str] = []
    seen_custom_rules: set[str] = set()

    for raw_line in DEFAULT_CUSTOM_RULES + existing_custom:
        s = raw_line.strip()
        if not s:
            continue
        if is_comment_line(s):
            # 自定义区块内的注释原样保留（仅避免连续重复）
            if not merged_custom or merged_custom[-1] != s:
                merged_custom.append(s)
        else:
            converted = convert_rule_format(s)
            if not converted:
                continue
            key = dedup_key_for_rule(converted)
            if key not in seen_custom_rules:
                seen_custom_rules.add(key)
                merged_custom.append(converted)

    # ---------- 2. 下载各订阅源并执行转换、去重与分组 ----------
    whitelist_rules: list[str] = []
    seen_whitelist: set[str] = set()

    grouped_rules: dict[str, list[str]] = defaultdict(list)
    grouped_comments: dict[str, list[str]] = defaultdict(list)

    other_rules: list[str] = []
    other_comments: list[str] = []

    seen_rules: set[str] = set()
    global_seen_comments: set[str] = set()

    for url in SOURCE_URLS:
        print(f"[INFO] 正在处理源: {url}")
        content = download_url(session, url)
        if not content:
            continue

        # 单个源内部去重集合（当 DEDUP_COMMENTS_GLOBALLY = False 时使用）
        source_seen_comments: set[str] = set()
        last_rule_group: str | None = None
        last_comment_norm: str | None = None

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # --- 注释行处理 ---
            if is_comment_line(line):
                if not KEEP_SOURCE_COMMENTS:
                    continue

                norm_comment = re.sub(r"\s+", " ", line)

                if DEDUP_COMMENTS_GLOBALLY:
                    # 模式 A：全局所有源中相同注释只保留第一条
                    if norm_comment in global_seen_comments:
                        continue
                    global_seen_comments.add(norm_comment)
                else:
                    # 模式 B（推荐）：同一源内重复或连续相邻重复的注释去重，
                    # 但允许不同源各自保留自己的分段标题注释（如不同源都有 "# Bilibili"）
                    if norm_comment == last_comment_norm or norm_comment in source_seen_comments:
                        continue
                    source_seen_comments.add(norm_comment)

                last_comment_norm = norm_comment

                # 优先按注释关键词匹配分组；若无关键词，则跟随上一条规则的分组
                grp = match_group(line) or last_rule_group
                if grp:
                    # 防止同一分组内相邻两行出现完全一样的注释
                    if not grouped_comments[grp] or grouped_comments[grp][-1] != line:
                        grouped_comments[grp].append(line)
                else:
                    if not other_comments or other_comments[-1] != line:
                        other_comments.append(line)
                continue

            # 遇到规则行后重置连续注释追踪
            last_comment_norm = None

            # --- 规则行格式转换 ---
            rule = convert_rule_format(line)
            if not rule:
                continue

            # --- 白名单规则单独前置 ---
            if rule.startswith("@@"):
                w_key = dedup_key_for_rule(rule)
                if w_key not in seen_whitelist:
                    seen_whitelist.add(w_key)
                    whitelist_rules.append(rule)
                continue

            # --- 全局规则去重 ---
            r_key = dedup_key_for_rule(rule)
            if r_key in seen_rules:
                continue
            seen_rules.add(r_key)

            # --- 按对象分组排列 ---
            grp = match_group(rule)
            last_rule_group = grp
            if grp:
                grouped_rules[grp].append(rule)
            else:
                other_rules.append(rule)

    # ---------- 3. 组装并写入最终文件 ----------
    output_lines: list[str] = [
        "# PCDN Filter List",
        "# 合并自多个来源，已执行格式转换、全局去重与对象分组排列",
        f"# 更新时间 (UTC+8): {get_beijing_time_str()}",
        "# 来源:",
    ]
    for u in SOURCE_URLS:
        output_lines.append(f"# - {u}")
    output_lines.append("")

    # 3.1 自定义规则区块
    if merged_custom:
        output_lines.append("### 自定义规则 ###")
        output_lines.extend(merged_custom)
        output_lines.append("")

    # 3.2 合并规则区块
    output_lines.append("### 合并规则 ###")

    # 白名单规则前置
    if whitelist_rules:
        output_lines.append("# --- 白名单规则 (Whitelist) ---")
        output_lines.extend(whitelist_rules)
        output_lines.append("")

    # 按 DOMAIN_GROUPS 配置顺序输出各个对象分组
    for grp_name in DOMAIN_GROUPS.keys():
        comments = grouped_comments.get(grp_name, [])
        rules = grouped_rules.get(grp_name, [])
        if comments or rules:
            output_lines.append(f"# === 对象分组: {grp_name} ===")
            if comments:
                output_lines.extend(comments)
            if rules:
                output_lines.extend(rules)
            output_lines.append("")

    # 输出未匹配任何预设分组的通用规则（包含 /.*pcdn.*\.(com|net|cn)$/ 等通用正则）
    if other_comments or other_rules:
        output_lines.append("# === 其他未分组规则与注释 ===")
        if other_comments:
            output_lines.extend(other_comments)
        if other_rules:
            output_lines.extend(other_rules)
        output_lines.append("")

    # 写入文件并压缩连续空行
    with open(OUTPUT_FILE, "w", encoding="utf-8", newline="\n") as f:
        prev_blank = False
        for line in output_lines:
            is_blank = not line.strip()
            if is_blank:
                if not prev_blank:
                    f.write("\n")
                prev_blank = True
            else:
                f.write(line + "\n")
                prev_blank = False

    total_final_rules = (
        len(merged_custom)
        + len(whitelist_rules)
        + sum(len(v) for v in grouped_rules.values())
        + len(other_rules)
    )
    print(f"[OK] 已生成 {OUTPUT_FILE}，合并去重后规则总数（含自定义）: {total_final_rules}")


if __name__ == "__main__":
    process_filter_lists()