#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PCDN 规则合并、格式转换、全局去重与分组排序脚本（适用于 GitHub Actions）
输出文件：AdGHome-PCDN.txt
"""

import re
import time
from datetime import datetime, timezone, timedelta
from collections import defaultdict
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


# ==============================================================================
# 1. 可配置区域（按需修改）
# ==============================================================================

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

# 域名/对象分组配置：
# key 为分组标识（同时用于生成分区注释），value 为匹配该分组的关键词列表（不区分大小写）。
# 规则行或注释行只要包含任一关键词，就会被归入对应分组并放在一起排列。
# 如需新增对象，直接在这里添加键值对即可。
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
    "p2p_regex": ["p2p", "pcdn"],
}

# 如果希望在脚本里写死一部分默认自定义规则，可填在这里；
# 同时脚本也会自动读取现有 AdGHome-PCDN.txt 中「自定义规则」区块的内容并保留。
DEFAULT_CUSTOM_RULES = [
    # "! 在此补充默认自定义规则"
]


# ==============================================================================
# 2. 网络下载与工具函数
# ==============================================================================

def create_retry_session(retries: int = 3, backoff_factor: float = 1.5) -> requests.Session:
    """创建带自动重试机制的 requests Session，提升 GitHub Actions 稳定性"""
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
        "User-Agent": "Mozilla/5.0 (compatible; PCDN-Filter-Merger/2.0)"
    })
    return session


def download_url(session: requests.Session, url: str) -> str:
    """下载单个规则源文本，失败时返回空字符串而不中断整个流程"""
    try:
        resp = session.get(url, timeout=30)
        resp.raise_for_status()
        resp.encoding = resp.apparent_encoding or "utf-8"
        return resp.text
    except Exception as exc:
        print(f"[WARN] 下载失败，已跳过: {url} -> {exc}")
        return ""


def get_beijing_time_str() -> str:
    """获取北京时间（UTC+8）时间字符串，方便在 GitHub Actions 日志/文件中查看"""
    tz_cn = timezone(timedelta(hours=8))
    return datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S")


def is_comment_line(line: str) -> bool:
    """
    判断是否为注释行。
    注意：正则规则通常以 '/' 开头且以 '/' 或 '/$' 结尾，不应误判为注释。
    """
    s = line.strip()
    if not s:
        return False
    if s.startswith("#") or s.startswith("!"):
        return True
    # 兼容部分源使用 // 写注释的情况（排除正则 /.../）
    if s.startswith("//") and not re.match(r"^/.+/[a-zA-Z]*$", s):
        return True
    return False


def is_regex_rule(rule: str) -> bool:
    """
    判断是否为正则表达式规则。
    例如：/.*pcdn.*\.(com|net|cn)$/ 或 /^https?:\/\/.*pcdn/
    正则规则必须原样保留，不能做大小写或域名符号改写。
    """
    s = rule.strip()
    if not s.startswith("/"):
        return False
    # 常见正则结尾：/ 或 /$ 或 /i 等修饰符
    return bool(re.search(r"/(\$|[a-zA-Z]*)$", s[1:]))


def convert_rule_format(line: str) -> str:
    """
    将其他常见规则格式统一转换为 AdGuard Home / Adblock 规则格式。
    支持转换示例：
      - DOMAIN-SUFFIX,d.kugou.com,REJECT      -> ||d.kugou.com^
      - DOMAIN,pcdn.example.com,REJECT       -> ||pcdn.example.com^
      - HOST-SUFFIX,d.kugou.com,REJECT       -> ||d.kugou.com^
      - 0.0.0.0 d.kugou.com                  -> ||d.kugou.com^
      - 127.0.0.1 d.kugou.com                -> ||d.kugou.com^
      - d.kugou.com（纯域名行）               -> ||d.kugou.com^
    对白名单（@@）、正则规则（/.../）、已有 ||...^ 规则保持原样或仅清理首尾空白。
    """
    s = line.strip()
    if not s:
        return ""

    # 1. 白名单规则原样保留（去掉多余首尾空格）
    if s.startswith("@@"):
        return s

    # 2. 正则规则原样保留（绝不破坏正则表达式）
    if is_regex_rule(s):
        return s

    # 3. Clash / Surge / Shadowrocket 常见域名规则：
    #    如 DOMAIN-SUFFIX,d.kugou.com,REJECT 或 DOMAIN,a.b.com,REJECT,no-resolve
    m_clash = re.match(
        r"^(?:DOMAIN-SUFFIX|DOMAIN|HOST-SUFFIX|HOST)\s*,\s*([^,\s]+)(?:\s*,.*)?$",
        s,
        flags=re.IGNORECASE,
    )
    if m_clash:
        domain = m_clash.group(1).strip().lstrip("*.").lower()
        return f"||{domain}^"

    # 4. Hosts 格式：如 0.0.0.0 d.kugou.com 或 127.0.0.1 d.kugou.com # comment
    m_hosts = re.match(
        r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1|::)\s+([A-Za-z0-9.-]+)(?:\s+#.*)?$",
        s,
    )
    if m_hosts:
        domain = m_hosts.group(1).strip().lstrip("*.").lower()
        if domain and domain not in ("localhost", "localhost.localdomain", "broadcasthost"):
            return f"||{domain}^"

    # 5. 已经是 Adblock/AdGuard 规则（如 ||d.kugou.com^、||d.kugou.com^$important 等）
    if s.startswith("||"):
        return s

    # 6. 纯域名行（不含空格、斜杠、星号、美元符号等特殊规则符）
    if re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", s):
        return f"||{s.lower()}^"

    # 7. 其他合法规则原样保留，防止误丢任何有效规则
    return s


def dedup_key_for_rule(rule: str) -> str:
    """
    生成规则的去重键：
    - 正则规则严格按原字符串去重，防止破坏正则语义
    - 普通域名/拦截规则忽略大小写和多余空白进行去重
    """
    s = rule.strip()
    if is_regex_rule(s):
        return s
    return re.sub(r"\s+", " ", s).lower()


def match_group(text: str) -> str | None:
    """
    根据文本内容匹配所属的域名/对象分组。
    返回分组名（如 'Bilibili'、'xiaohongshu'、'qq'、'douyucdn'）；若未匹配则返回 None。
    """
    lower_text = text.lower()
    for group_name, keywords in DOMAIN_GROUPS.items():
        for kw in keywords:
            if kw.lower() in lower_text:
                return group_name
    return None


# ==============================================================================
# 3. 读取已有文件中的自定义规则
# ==============================================================================

def load_existing_custom_rules(filepath: str) -> list[str]:
    """
    从现有的 AdGHome-PCDN.txt 中提取「自定义规则」区块内容，
    避免每次 GitHub Actions 覆盖写入时丢失手动维护的自定义规则。
    """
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

    # 去除首尾多余空行
    while custom_lines and not custom_lines[0].strip():
        custom_lines.pop(0)
    while custom_lines and not custom_lines[-1].strip():
        custom_lines.pop()

    return custom_lines


# ==============================================================================
# 4. 主处理流程：下载 -> 转换 -> 全局去重 -> 分组排列 -> 输出
# ==============================================================================

def process_filter_lists() -> None:
    session = create_retry_session()

    # ---------- 4.1 收集自定义规则并去重 ----------
    existing_custom = load_existing_custom_rules(OUTPUT_FILE)
    merged_custom: list[str] = []
    seen_custom: set[str] = set()

    for raw_line in DEFAULT_CUSTOM_RULES + existing_custom:
        s = raw_line.strip()
        if not s:
            continue
        if is_comment_line(s):
            if s not in seen_custom:
                seen_custom.add(s)
                merged_custom.append(s)
        else:
            converted = convert_rule_format(s)
            key = dedup_key_for_rule(converted)
            if key not in seen_custom:
                seen_custom.add(key)
                merged_custom.append(converted)

    # ---------- 4.2 下载各源并执行全局去重与分组 ----------
    whitelist_rules: list[str] = []
    seen_whitelist: set[str] = set()

    # 按分组存放规则与注释（保持各自分组内的出现顺序）
    grouped_rules: dict[str, list[str]] = defaultdict(list)
    grouped_comments: dict[str, list[str]] = defaultdict(list)

    # 未匹配任何预设分组的普通规则 & 注释
    other_rules: list[str] = []
    other_comments: list[str] = []

    seen_rules: set[str] = set()
    seen_comments: set[str] = set()

    # 记录上一条有效规则所属分组，用于辅助归类紧跟其后的说明注释
    last_rule_group: str | None = None

    for url in SOURCE_URLS:
        print(f"[INFO] 正在处理源: {url}")
        content = download_url(session, url)
        if not content:
            continue

        last_rule_group = None

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # --- 处理注释行 ---
            if is_comment_line(line):
                comment_key = re.sub(r"\s+", " ", line)
                if comment_key in seen_comments:
                    continue
                seen_comments.add(comment_key)

                # 优先按注释自身关键词归组；若注释本身无关键词，则跟随上一条同源规则的分组
                grp = match_group(line) or last_rule_group
                if grp:
                    grouped_comments[grp].append(line)
                else:
                    other_comments.append(line)
                continue

            # --- 处理规则行（先转换格式，再全局去重） ---
            rule = convert_rule_format(line)
            if not rule:
                continue

            # 白名单规则（@@开头）单独前置，避免被后续拦截规则覆盖
            if rule.startswith("@@"):
                w_key = dedup_key_for_rule(rule)
                if w_key not in seen_whitelist:
                    seen_whitelist.add(w_key)
                    whitelist_rules.append(rule)
                continue

            r_key = dedup_key_for_rule(rule)
            if r_key in seen_rules:
                continue
            seen_rules.add(r_key)

            grp = match_group(rule)
            last_rule_group = grp
            if grp:
                grouped_rules[grp].append(rule)
            else:
                other_rules.append(rule)

    # ---------- 4.3 组装最终输出内容 ----------
    output_lines: list[str] = [
        "# PCDN Filter List",
        "# 合并自多个来源，已执行格式转换、全局去重与对象分组排列",
        f"# 更新时间 (UTC+8): {get_beijing_time_str()}",
        "# 来源:",
    ]
    for u in SOURCE_URLS:
        output_lines.append(f"# - {u}")
    output_lines.append("")

    # 自定义规则区块
    if merged_custom:
        output_lines.append("### 自定义规则 ###")
        output_lines.extend(merged_custom)
        output_lines.append("")

    # 合并规则区块
    output_lines.append("### 合并规则 ###")

    # 1) 白名单规则集中前置
    if whitelist_rules:
        output_lines.append("# --- 白名单规则 (Whitelist) ---")
        output_lines.extend(whitelist_rules)
        output_lines.append("")

    # 2) 按配置的域名/对象分组排列（同类注释与规则放在一起）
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

    # 3) 未归入特定分组的其他规则与注释（包括通用正则如 /.*pcdn.*\.(com|net|cn)$/）
    if other_comments or other_rules:
        output_lines.append("# === 其他未分组规则与注释 ===")
        if other_comments:
            output_lines.extend(other_comments)
        if other_rules:
            output_lines.extend(other_rules)
        output_lines.append("")

    # ---------- 4.4 写入文件（压缩连续空行） ----------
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