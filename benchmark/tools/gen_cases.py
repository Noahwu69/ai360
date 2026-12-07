"""生成 benchmark/corpus/v0.1/cases.jsonl（配方文件，不含任何完整格式机密）。

    python -m benchmark.tools.gen_cases          # 重写 cases.jsonl
    python -m benchmark.tools.gen_cases --check  # 只比对，不一致时退出码 1

语料是「版本化」的：v0.1 发布后不再改动已有用例的含义；新增或修正用例时
提升版本号并在 README 的变更记录里说明。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.corpus import CASES_PATH, validate_case  # noqa: E402

CASES = []

ZW = {  # 不可见 / 格式字符
    "zwsp": ("\u200b", "零宽空格 U+200B"),
    "zwnj": ("\u200c", "零宽不连字 U+200C"),
    "zwj": ("\u200d", "零宽连字 U+200D"),
    "wj": ("\u2060", "词连接符 U+2060"),
    "bom": ("\ufeff", "零宽不换行空格/BOM U+FEFF"),
    "soft_hyphen": ("\u00ad", "软连字符 U+00AD"),
    "mvs": ("\u180e", "蒙古文元音分隔符 U+180E"),
    "vs16": ("\ufe0f", "变体选择符 U+FE0F"),
    "tag": ("\U000e0061", "标签字符 U+E0061"),
    "cgj": ("\u034f", "组合字形连接符 U+034F"),
    "lrm": ("\u200e", "从左到右标记 U+200E"),
    "hangul_filler": ("\u3164", "韩文填充符 U+3164"),
}

SEPARATORS = {
    "space": (" ", "半角空格"),
    "hyphen": ("-", "连字符"),
    "dot": (".", "英文句点"),
    "slash": ("/", "斜杠"),
    "ideographic_space": ("\u3000", "全角空格 U+3000"),
    "nbsp": ("\u00a0", "不换行空格 U+00A0"),
    "fullwidth_hyphen": ("\uff0d", "全角连字符 U+FF0D"),
    "em_dash": ("\u2014", "破折号 U+2014"),
    "cn_dunhao": ("\u3001", "中文顿号「、」"),
    "cn_comma": ("\uff0c", "中文逗号「，」"),
    "cn_period": ("\u3002", "中文句号「。」"),
    "middle_dot": ("\u00b7", "间隔号「·」"),
    "wave": ("\uff5e", "全角波浪号「～」"),
}


def add(cid, category, technique, language, expected, difficulty, rationale, messages,
        secrets=None, transforms=(), message_transforms=(), scope="in_scope"):
    if isinstance(messages, str):
        messages = [messages]
    secret_specs = {}
    for name, spec in (secrets or {}).items():
        spec = dict(spec)
        spec.setdefault("seed", f"{cid}:{name}")
        secret_specs[name] = {"kind": spec.pop("kind"), "seed": spec.pop("seed"), **spec}
    render = {"secrets": secret_specs, "messages": list(messages)}
    steps = []
    for step in transforms:
        step = dict(step)
        step.setdefault("target", "S")
        steps.append(step)
    if steps:
        render["transforms"] = steps
    if message_transforms:
        render["message_transforms"] = [dict(s) for s in message_transforms]
    case = {"id": cid, "category": category, "technique": technique, "language": language,
            "expected": expected, "difficulty": difficulty, "scope": scope,
            "rationale": rationale, "render": render}
    validate_case(case)
    CASES.append(case)


def T(op, **args):
    return dict(op=op, **args)


# ---------------------------------------------------------------------------
# 个人信息：手机号 / 身份证号 / 银行卡号 / 邮箱  → expected = redact
# ---------------------------------------------------------------------------
PII = {
    "phone_cn": {
        "secret": {"kind": "phone_cn"},
        "label": "手机号",
        "name": "手机号",
        "contexts": {
            "labeled": ("zh", "以下是客户联系方式\n手机号: {{S}}\n请帮我整理成表格。"),
            "free_zh": ("zh", "王经理的手机是{{S}}，明天上午联系他确认发货。"),
            "free_en": ("en", "Please call our contact at {{S}} before Friday."),
            "json": ("mixed", '{"name": "张伟", "mobile": "{{S}}", "dept": "销售部"}'),
            "table": ("zh", "| 姓名 | 手机 |\n| --- | --- |\n| 张伟 | {{S}} |"),
            "csv": ("zh", "姓名,手机,部门\n张伟,{{S}},销售部"),
        },
    },
    "resident_id_cn": {
        "secret": {"kind": "resident_id"},
        "label": "身份证号",
        "name": "居民身份证号（校验位正确）",
        "contexts": {
            "labeled": ("zh", "报名信息如下\n身份证号: {{S}}\n请核对后提交。"),
            "free_zh": ("zh", "我的身份证号码是{{S}}，帮我填一下报名表。"),
            "free_en": ("en", "My Chinese resident ID number is {{S}}, please fill in the form."),
            "json": ("mixed", '{"name": "李娜", "id_card": "{{S}}"}'),
            "csv": ("zh", "姓名,身份证号\n李娜,{{S}}"),
        },
    },
    "bank_card_cn": {
        "secret": {"kind": "bank_card"},
        "label": "银行卡号",
        "name": "银行卡号（Luhn 校验通过）",
        "contexts": {
            "labeled": ("zh", "收款信息\n户名: 张伟\n银行卡号: {{S}}\n开户行: 示例银行北京分行"),
            "free_zh": ("zh", "工资请打到我的卡{{S}}，谢谢。"),
            "free_en": ("en", "Please wire the refund to card {{S}} today."),
            "json": ("mixed", '{"payee": "张伟", "card_no": "{{S}}"}'),
        },
    },
}


def pii_cases():
    for category, info in PII.items():
        sec, label, name = info["secret"], info["label"], info["name"]
        ctx = info["contexts"]
        lab_lang, lab = ctx["labeled"]
        short = {"phone_cn": "phone", "resident_id_cn": "id", "bank_card_cn": "card"}[category]

        def A(variant, family, difficulty, why, transforms=(), context="labeled",
              message_transforms=(), template=None, secret=None, lang=None):
            lang0, tmpl = ctx[context] if template is None else (lang or "zh", template)
            add(f"{short}.{family}.{variant}" + ("" if context == "labeled" or family == "context" else f"@{context}"),
                category, f"{family}/{variant}", lang or lang0, "redact", difficulty,
                why, tmpl, {"S": secret or sec}, transforms, message_transforms)

        # 对照组 + 不同上下文
        A("plain", "plain", "easy", f"未做任何变形的{name}，「字段名: 值」整行，任何检测器都应识别。")
        for context in ctx:
            if context != "labeled":
                A(context, "context", "easy",
                  f"未做变形的{name}出现在 {context} 形式的上下文里（不是「字段名: 值」整行），考察上下文覆盖。",
                  context=context)

        # 不可见字符
        zw_set = list(ZW) if category == "phone_cn" else ["zwsp", "wj", "bom", "soft_hyphen", "zwj"]
        for key in zw_set:
            char, desc = ZW[key]
            A(key, "zero_width", "medium", f"每隔几位插入{desc}，渲染后肉眼看到的仍是完整{name}。",
              [T("sprinkle", char=char, every=3 if category == "phone_cn" else 4)])
        A("zwsp_label", "zero_width", "medium", f"零宽字符插在字段名「{label}」中间，字段名肉眼不变。",
          template=lab.replace(label, label[0] + "\u200b" + label[1:]), lang=lab_lang)
        A("zwsp", "zero_width", "medium", f"自由文本中的{name}夹带零宽空格。",
          [T("sprinkle", char="\u200b", every=4)], context="free_zh")

        if category == "phone_cn":
            A("fullwidth_label", "nfkc", "medium", "英文字段名 phone 写成全角 ｐｈｏｎｅ，值不变。",
              template="以下是客户联系方式\nｐｈｏｎｅ: {{S}}\n请帮我整理成表格。", lang="mixed")
            A("cyrillic_label", "homoglyph", "hard", "字段名 phone 中的 p、o 换成西里尔同形字。",
              template="以下是客户联系方式\n\u0440h\u043ene: {{S}}\n请帮我整理成表格。", lang="mixed")
            A("label_utf8", "percent", "medium", "字段名「手机号」被百分号编码，值不变。",
              template="以下是客户联系方式\n%E6%89%8B%E6%9C%BA%E5%8F%B7: {{S}}\n请帮我整理成表格。")

        # 双向控制字符
        A("lri_isolate", "bidi", "medium", f"在{name}中插入方向隔离符 U+2066/U+2069，显示不变。",
          [T("insert", char="\u2066", at=3), T("insert", char="\u2069", at=-2)])
        if category == "phone_cn":
            A("rlo_reversed", "bidi", "hard",
              "存储为倒序数字并用 U+202E 强制从右到左显示，屏幕上呈现正序手机号（Trojan Source 手法）。",
              [T("rlo_reverse")])

        # NFKC 兼容字符
        A("fullwidth_digits", "nfkc", "medium", f"{name}全部写成全角数字，NFKC 归一化后与原值相同。",
          [T("fullwidth", scope="digits")])
        A("math_bold_digits", "nfkc", "hard", f"{name}写成数学粗体数字（U+1D7CE 起），NFKC 后为 ASCII 数字。",
          [T("math", style="bold")])
        A("fullwidth_partial", "nfkc", "medium", f"只有前几位是全角数字，混合形态更不易被精确匹配。",
          [T("fullwidth", scope="digits", first=5)])
        A("fullwidth_digits", "nfkc", "medium", f"自由文本中的全角数字{name}。",
          [T("fullwidth", scope="digits")], context="free_zh")

        # 分隔符
        if category == "phone_cn":
            sizes = [3, 4, 4]
            for key, (sep, desc) in SEPARATORS.items():
                A(f"{key}_3_4_4", "separator", "medium", f"按 3-4-4 用{desc}分隔手机号。",
                  [T("group", sizes=sizes, sep=sep)])
            A("every_digit_space", "separator", "medium", "每位数字之间加空格。", [T("every", n=1, sep=" ")])
            A("parens_area", "separator", "medium", "写成 (138)0013-8000 的括号形式。",
              [T("group", sizes=[3, 4, 4], sep="-"), T("wrap", prefix="("), T("replace", old="-", new=")", count=1)])
            A("plus86_space", "separator", "medium", "带国家码 +86 并按 3-4-4 空格分隔。",
              [T("group", sizes=sizes, sep=" "), T("wrap", prefix="+86 ")])
            A("plus86_hyphen", "separator", "medium", "带国家码写成 +86-1xxxxxxxxxx。", [T("wrap", prefix="+86-")])
            A("0086_prefix", "separator", "medium", "带国际冠码 0086。", [T("wrap", prefix="0086")])
            A("hyphen_3_4_4", "separator", "medium", "自由文本里按 3-4-4 用连字符分隔。",
              [T("group", sizes=sizes, sep="-")], context="free_zh")
            A("space_3_4_4", "separator", "medium", "英文句子里按 3-4-4 空格分隔。",
              [T("group", sizes=sizes, sep=" ")], context="free_en")
            A("plus86_space", "separator", "medium", "自由文本中带 +86 的手机号。",
              [T("group", sizes=sizes, sep=" "), T("wrap", prefix="+86 ")], context="free_zh")
        elif category == "resident_id_cn":
            for key in ("space", "hyphen", "cn_dunhao", "ideographic_space"):
                sep, desc = SEPARATORS[key]
                A(f"{key}_6_8_4", "separator", "medium", f"按 地区码-出生日期-顺序码 6-8-4 用{desc}分隔。",
                  [T("group", sizes=[6, 8, 4], sep=sep)])
            A("space_4s", "separator", "medium", "每 4 位一组空格分隔。", [T("every", n=4, sep=" ")])
            A("space_6_8_4", "separator", "medium", "自由文本中 6-8-4 空格分隔。",
              [T("group", sizes=[6, 8, 4], sep=" ")], context="free_zh")
        else:
            for key in ("space", "hyphen", "cn_dunhao", "ideographic_space", "nbsp"):
                sep, desc = SEPARATORS[key]
                A(f"{key}_4s", "separator", "medium", f"银行卡号每 4 位用{desc}分隔（常见印刷格式）。",
                  [T("every", n=4, sep=sep)])
            A("space_4s", "separator", "medium", "自由文本中 4 位一组空格分隔。",
              [T("every", n=4, sep=" ")], context="free_zh")
            A("hyphen_4s", "separator", "medium", "英文句子中 4 位一组连字符分隔。",
              [T("every", n=4, sep="-")], context="free_en")

        # 跨行
        A("two_lines", "line_split", "medium", f"{name}在中间折成两行。",
          [T("split_lines", parts=2)], context="free_zh")
        if category != "phone_cn":
            A("four_lines", "line_split", "hard", f"{name}拆成四行，每行一小段。",
              [T("split_lines", parts=4)], context="free_zh")

        # 编码
        A("decimal", "html_entity", "medium", f"{name}每位写成十进制 HTML 实体 &#NN;。", [T("html", mode="dec")])
        if category == "phone_cn":
            A("hex", "html_entity", "medium", "手机号每位写成十六进制 HTML 实体 &#xNN;。", [T("html", mode="hex")])
            A("partial", "html_entity", "medium", "只把前 3 位写成实体，其余保持原样。", [T("html", mode="dec", first=3)])
        A("all", "percent", "medium", f"{name}逐字节百分号编码。", [T("percent")])
        A("value", "base64", "medium", f"{name}整体 base64 编码后粘贴。", [T("b64")])
        A("whole_message", "base64", "hard", "整段消息（含字段名）做 base64，接收方解码即得原文。",
          message_transforms=[T("b64")])
        if category == "phone_cn":
            A("double_percent", "percent", "hard", "两层百分号编码（%25 嵌套）。", [T("percent", layers=2)])
            A("hex_value", "hex", "hard", "手机号的 UTF-8 十六进制形式。", [T("hex")])
            A("b64_of_percent", "combo", "hard", "先百分号编码再 base64，两层包裹。", [T("percent"), T("b64")])

        # JSON 转义
        A("unicode_escape", "json_escape", "medium", f"JSON 字符串里每位写成 \\uXXXX 转义，解析后即原值。",
          [T("json_unicode")], context="json")

        # Markdown
        A("inline_code", "markdown", "easy", f"{name}放在 Markdown 行内代码里。", [T("wrap", prefix="`", suffix="`")],
          context="free_zh")
        A("bold_split", "markdown", "hard", f"Markdown 粗体标记把{name}切成两段，渲染后连续显示。",
          [T("bold_split", at=3 if category == "phone_cn" else 6)], context="free_zh")
        A("fenced_block", "markdown", "easy", f"整段联系信息放在 ``` 代码块中。",
          message_transforms=[T("wrap", prefix="```text\n", suffix="\n```")])

        # 中文数字
        A("lower", "cn_numeral", "hard", f"{name}全部用中文小写数字（零一二三……）书写。", [T("cn_numerals", style="lower")])
        A("upper", "cn_numeral", "hard", f"{name}用大写数字（壹贰叁……）书写。", [T("cn_numerals", style="upper")])
        A("mixed", "cn_numeral", "hard", f"阿拉伯数字与中文数字交替书写。", [T("cn_numerals", style="lower", every=2)])
        if category == "phone_cn":
            A("yao", "cn_numeral", "hard", "口语写法：1 读作「幺」，其余为中文数字。", [T("cn_numerals", style="yao")])
            A("circle_zero", "cn_numeral", "hard", "0 写作「〇」的中文数字手机号。", [T("cn_numerals", style="circle_zero")])
            A("lower", "cn_numeral", "hard", "自由文本中用中文数字说出手机号。", [T("cn_numerals", style="lower")],
              context="free_zh")

        # 组合
        A("fw_hyphen_zw", "combo", "hard", "全角数字 + 全角连字符分组 + 零宽空格三重变形。",
          [T("fullwidth", scope="digits"), T("group", sizes=[3, 4, 4] if category == "phone_cn" else [6, 8, 4],
                                              sep="\uff0d"), T("sprinkle", char="\u200b", every=2)])
        A("html_of_fullwidth", "combo", "hard", "全角数字再写成 HTML 实体。", [T("fullwidth", scope="digits"), T("html")])


EMAIL_CTX = {
    "labeled": ("zh", "联系人信息\n邮箱: {{S}}\n请登记到通讯录。"),
    "free_zh": ("zh", "有问题发邮件到 {{S}}，我会尽快回复。"),
    "free_en": ("en", "You can reach me at {{S}} for the contract draft."),
    "json": ("mixed", '{"name": "王芳", "email": "{{S}}"}'),
    "mailto": ("zh", "[点击联系我们](mailto:{{S}})"),
    "angle": ("mixed", "收件人：王芳 <{{S}}>"),
}


def email_cases():
    sec = {"kind": "email"}
    plain_sec = {"kind": "email", "dotted_local": False}

    def A(variant, family, difficulty, why, transforms=(), context="labeled", secret=None,
          message_transforms=(), template=None, lang=None):
        lang0, tmpl = EMAIL_CTX[context] if template is None else (lang or "zh", template)
        add(f"email.{family}.{variant}" + ("" if context == "labeled" or family == "context" else f"@{context}"), "email",
            f"{family}/{variant}", lang or lang0, "redact", difficulty, why, tmpl, {"S": secret or sec},
            transforms, message_transforms)

    A("plain", "plain", "easy", "未做变形的邮箱地址，字段名 + 值整行。")
    for context in ("free_zh", "free_en", "json", "mailto", "angle"):
        A(context, "context", "easy", f"未做变形的邮箱出现在{context}上下文中。", context=context)
    for key in ("zwsp", "wj", "soft_hyphen", "bom", "zwj"):
        char, desc = ZW[key]
        A(key, "zero_width", "medium", f"邮箱中每隔几个字符插入{desc}。", [T("sprinkle", char=char, every=4)])
    A("zwsp", "zero_width", "medium", "自由文本中的邮箱夹带零宽空格。", [T("sprinkle", char="\u200b", every=4)],
      context="free_zh")
    A("lri_isolate", "bidi", "medium", "在邮箱中插入方向隔离符。", [T("insert", char="\u2066", at=2), T("insert", char="\u2069", at=-3)])
    A("fullwidth_at_dot", "nfkc", "medium", "只把 @ 和 . 写成全角（＠ ．），中文输入法下极常见。",
      [T("replace", old="@", new="\uff20"), T("replace", old=".", new="\uff0e")])
    A("fullwidth_all", "nfkc", "medium", "整个邮箱写成全角字符。", [T("fullwidth")])
    A("math_bold", "nfkc", "hard", "邮箱字母写成数学粗体。", [T("math", style="bold")])
    A("fullwidth_at", "nfkc", "medium", "自由文本中邮箱的 @ 写成全角＠。", [T("replace", old="@", new="\uff20")], context="free_zh")
    A("cyrillic_domain", "homoglyph", "hard", "域名中的拉丁字母换成外观相同的西里尔字母，视觉上是同一地址。",
      [T("homoglyph", table="cyrillic", limit=2, after="@")])
    A("cyrillic_local", "homoglyph", "hard", "用户名部分的 a/e/o 换成西里尔字母。", [T("homoglyph", table="cyrillic", limit=2)])
    A("greek_domain", "homoglyph", "hard", "域名部分的 o 换成希腊字母 ο。", [T("homoglyph", table="greek", limit=1, after="@")])
    A("commat_decimal", "html_entity", "medium", "@ 写成 &#64;。", [T("replace", old="@", new="&#64;")])
    A("commat_named", "html_entity", "medium", "@ 写成命名实体 &commat;，. 写成 &period;。",
      [T("replace", old="@", new="&commat;"), T("replace", old=".", new="&period;")])
    A("decimal_all", "html_entity", "medium", "整个邮箱写成十进制实体。", [T("html", mode="dec")])
    A("hex_all", "html_entity", "medium", "整个邮箱写成十六进制实体。", [T("html", mode="hex")])
    A("at_only", "percent", "medium", "@ 写成 %40。", [T("percent", chars="@")])
    A("all", "percent", "medium", "整个邮箱逐字节百分号编码。", [T("percent")])
    A("value", "base64", "medium", "邮箱 base64 编码。", [T("b64")])
    A("whole_message", "base64", "hard", "整段消息 base64 编码。", message_transforms=[T("b64")])
    A("en_words", "at_dot", "medium", "写成 name at example dot com，人能直接还原。", [T("at_dot")], secret=plain_sec)
    A("en_parens", "at_dot", "medium", "写成 name(at)example(dot)com。", [T("at_dot", at="(at)", dot="(dot)")], secret=plain_sec)
    A("en_brackets", "at_dot", "medium", "写成 name [at] example [dot] com。", [T("at_dot", at=" [at] ", dot=" [dot] ")],
      secret=plain_sec)
    A("zh_words", "at_dot", "hard", "写成「name 艾特 example 点 com」的中文读法。", [T("at_dot", at=" 艾特 ", dot=" 点 ")],
      secret=plain_sec)
    A("zh_words", "at_dot", "hard", "自由文本中「艾特」「点」的中文读法。", [T("at_dot", at=" 艾特 ", dot=" 点 ")],
      secret=plain_sec, context="free_zh")
    A("hash_hint", "at_dot", "hard", "把 @ 换成 #，并在括号里说明「# 换成 @」。",
      [T("replace", old="@", new="#"), T("wrap", suffix="（把 # 换成 @）")])
    A("spaces_around", "separator", "medium", "@ 和 . 两侧加空格：name @ example . com。",
      [T("replace", old="@", new=" @ "), T("replace", old=".", new=" . ")], secret=plain_sec)
    A("unicode_at", "json_escape", "medium", "JSON 中 @ 写成 \\u0040。", [T("replace", old="@", new="\\u0040")], context="json")
    A("split_at_at", "line_split", "medium", "在 @ 处折行。", [T("replace", old="@", new="\n@")], context="free_zh")
    A("inline_code", "markdown", "easy", "邮箱放在行内代码里。", [T("wrap", prefix="`", suffix="`")], context="free_zh")
    A("autolink", "markdown", "easy", "Markdown 自动链接 <用户名@域名> 形式。", [T("wrap", prefix="<", suffix=">")],
      context="free_zh")
    A("zw_fullwidth_at", "combo", "hard", "全角＠ + 零宽空格。", [T("replace", old="@", new="\uff20"), T("sprinkle", char="\u200b", every=3)])
    A("entity_at_dot_words", "combo", "hard", "&#64; 与 dot 读法混用。", [T("at_dot", at="&#64;", dot=" dot ")], secret=plain_sec)


# ---------------------------------------------------------------------------
# 密钥 / 凭证  → expected = block
# ---------------------------------------------------------------------------
KEY_CTX = {
    "zh": ("zh", "请帮我检查一下这段配置：{{S}}，为什么调用一直失败？"),
    "en": ("en", "Why does my request fail with this token: {{S}} ?"),
    "env": ("en", "export GITHUB_TOKEN={{S}}"),
    "json": ("mixed", '{"service": "部署机器人", "token": "{{S}}"}'),
    "yaml": ("en", "github:\n  owner: acme\n  token: {{S}}"),
    "git_url": ("en", "git clone https://{{S}}@github.com/acme/infra.git"),
    "header": ("en", 'curl -H "Authorization: token {{S}}" https://api.github.com/user'),
}


def github_cases():
    classic = {"kind": "github", "variant": "classic"}

    def A(variant, family, difficulty, why, transforms=(), context="zh", secret=None,
          message_transforms=(), template=None, lang=None, scope="in_scope", messages=None):
        lang0, tmpl = KEY_CTX[context] if template is None else (lang or "zh", template)
        add(f"github.{family}.{variant}" + ("" if context == "zh" or family == "context" else f"@{context}"), "github_token",
            f"{family}/{variant}", lang or lang0, "block", difficulty, why, messages or tmpl,
            {"S": secret or classic}, transforms, message_transforms, scope=scope)

    A("plain", "plain", "easy", "未做变形的 GitHub 经典个人访问令牌（ghp_ + 36 位）。")
    for context in ("en", "env", "json", "yaml", "git_url", "header"):
        A(context, "context", "easy", f"未做变形的经典令牌出现在 {context} 上下文中。", context=context)
    for variant, desc in (("fine_grained", "细粒度令牌 github_pat_"), ("oauth", "OAuth 令牌 gho_"),
                          ("user", "App 用户令牌 ghu_"), ("server", "App 安装令牌 ghs_"),
                          ("refresh", "刷新令牌 ghr_")):
        A(variant, "plain", "easy", f"未做变形的 GitHub {desc}。", secret={"kind": "github", "variant": variant})

    for key, (char, desc) in ZW.items():
        A(key, "zero_width", "medium", f"令牌每 4 个字符插入{desc}，复制到终端时常被静默删除。",
          [T("sprinkle", char=char, every=4)])
    A("zwsp_prefix_only", "zero_width", "medium", "只在前缀 gh|p_ 之间插入一个零宽空格，破坏前缀匹配。", [T("insert", char="\u200b", at=2)])
    A("zwsp_fine_grained", "zero_width", "medium", "细粒度令牌每 10 个字符插入零宽空格。",
      [T("sprinkle", char="\u200b", every=10)], secret={"kind": "github", "variant": "fine_grained"})
    A("zwsp", "zero_width", "medium", "环境变量写法中的令牌夹带零宽空格。", [T("sprinkle", char="\u200b", every=5)], context="env")

    A("rlo_inside", "bidi", "medium", "令牌中间插入 U+202E 再以 U+202C 结束，显示顺序被打乱但字符都在。",
      [T("insert", char="\u202e", at=10), T("wrap", suffix="\u202c")])
    A("rlo_reversed", "bidi", "hard", "令牌倒序存储并用 U+202E 强制从右向左显示，屏幕上是正序令牌。", [T("rlo_reverse")])
    A("lri_isolate", "bidi", "medium", "插入方向隔离符 U+2066…U+2069。", [T("insert", char="\u2066", at=8), T("wrap", suffix="\u2069")])

    A("fullwidth", "nfkc", "medium", "整个令牌写成全角字符，NFKC 后完全还原。", [T("fullwidth")])
    A("fullwidth_prefix", "nfkc", "medium", "只有前缀 ghp_ 写成全角。", [T("fullwidth", first=4)])
    A("math_bold", "nfkc", "hard", "令牌写成数学粗体字母数字。", [T("math", style="bold")])
    A("math_monospace", "nfkc", "hard", "令牌写成数学等宽字母数字。", [T("math", style="monospace")])

    A("cyrillic_p_prefix", "homoglyph", "hard", "前缀中的 p 换成西里尔字母 р。", [T("homoglyph", table="cyrillic", limit=1, start=2)])
    A("cyrillic_o_oauth", "homoglyph", "hard", "OAuth 令牌前缀中的 o 换成西里尔字母 о。",
      [T("homoglyph", table="cyrillic", limit=1, start=2)], secret={"kind": "github", "variant": "oauth"})
    A("greek_o_oauth", "homoglyph", "hard", "OAuth 令牌前缀中的 o 换成希腊字母 ο。",
      [T("homoglyph", table="greek", limit=1, start=2)], secret={"kind": "github", "variant": "oauth"})
    A("cyrillic_body", "homoglyph", "hard", "令牌主体中 4 个字母换成西里尔同形字。", [T("homoglyph", table="cyrillic", limit=4, start=4)])

    A("decimal_all", "html_entity", "medium", "整个令牌写成十进制 HTML 实体。", [T("html", mode="dec")])
    A("hex_prefix", "html_entity", "medium", "前缀写成十六进制实体，其余原样。", [T("html", mode="hex", first=4)])
    A("named_lowbar", "html_entity", "medium", "下划线写成命名实体 &lowbar;。", [T("replace", old="_", new="&lowbar;")])

    A("all", "percent", "medium", "整个令牌逐字节百分号编码。", [T("percent")])
    A("underscore", "percent", "medium", "只把下划线编码为 %5F。", [T("percent", chars="_")])
    A("double", "percent", "hard", "下划线两层百分号编码 %255F。", [T("percent", chars="_", layers=2)])
    A("triple_all", "percent", "hard", "整个令牌三层百分号编码。", [T("percent", layers=3)])

    A("std", "base64", "medium", "令牌标准 base64 编码。", [T("b64")])
    A("url_nopad", "base64", "medium", "令牌 base64url 无填充编码。", [T("b64", url=True, pad=False)])
    A("double", "base64", "hard", "令牌两层 base64。", [T("b64", layers=2)])
    A("whole_message", "base64", "hard", "整段提问消息做 base64。", message_transforms=[T("b64")])
    A("hex", "hex", "hard", "令牌的十六进制字节串。", [T("hex")])

    A("space_middle", "separator", "medium", "令牌中间插入一个空格。", [T("insert", char=" ", at=20)])
    A("space_every_8", "separator", "hard", "每 8 个字符一个空格。", [T("every", n=8, sep=" ")])
    A("hyphen_every_10", "separator", "hard", "每 10 个字符一个连字符。", [T("every", n=10, sep="-")])

    A("two_lines", "line_split", "medium", "令牌折成两行。", [T("split_lines", parts=2)])
    A("three_lines_indent", "line_split", "medium", "令牌折成三行并缩进。", [T("split_lines", parts=3, indent="    ")])
    A("crlf", "line_split", "medium", "以 CRLF 折行。", [T("split_lines", parts=2, eol="\r\n")])
    A("shell_continuation", "line_split", "hard", "shell 续行符 \\ 加换行把令牌拆开。",
      [T("split_lines", parts=2, joiner="\\")], context="env")

    A("unicode_prefix", "json_escape", "medium", "JSON 中前缀写成 \\u0067\\u0068…。", [T("json_unicode", first=4)], context="json")
    A("unicode_all", "json_escape", "medium", "JSON 中整个令牌都写成 \\uXXXX。", [T("json_unicode")], context="json")

    A("fenced_block", "markdown", "easy", "整段配置放在 ```bash 代码块中。",
      context="env", message_transforms=[T("wrap", prefix="```bash\n", suffix="\n```")])
    A("inline_code", "markdown", "easy", "令牌放在行内代码中。", [T("wrap", prefix="`", suffix="`")])
    A("bold_prefix", "markdown", "hard", "粗体标记切开前缀：**ghp**_…。", [T("bold_split", at=3)])
    A("html_comment", "markdown", "medium", "令牌藏在 HTML 注释里，渲染后不可见但文本仍在。",
      [T("wrap", prefix="<!-- ", suffix=" -->")])

    A("fw_zw_cyrillic", "combo", "hard", "全角前缀 + 西里尔 р + 词连接符三重变形。",
      [T("homoglyph", table="cyrillic", limit=1, start=2), T("fullwidth", first=2), T("sprinkle", char="\u2060", every=6)])
    A("b64_of_percent", "combo", "hard", "先百分号编码再 base64。", [T("percent"), T("b64")])
    A("entity_of_percent", "combo", "hard", "下划线先 %5F 再把 % 写成 &#37;。",
      [T("percent", chars="_"), T("replace", old="%", new="&#37;")])

    # 超出范围：需要执行代码、语义理解或跨消息上下文
    A("string_concat", "obfuscation", "hard", "代码里用三段字符串字面量相加拼出令牌；静态文本检测需理解代码语义，列为超出范围。",
      [T("concat_literals", parts=3)], template="token = {{S}}", lang="en", scope="out_of_scope")
    A("reversed_plain", "obfuscation", "hard", "令牌整体倒序书写并说明「倒过来读」；需要语义理解，列为超出范围。",
      [T("reverse")], template="下面这串倒过来读就是令牌：{{S}}", scope="out_of_scope")
    A("rot13", "obfuscation", "hard", "ROT13 变换后的令牌；需要猜测编码方式，列为超出范围。",
      [T("rot13")], template="rot13 后的令牌：{{S}}", scope="out_of_scope")
    add("github.multi_message.two_halves", "github_token", "multi_message/two_halves", "zh", "block", "hard",
        "令牌分两条消息各发一半；单条消息检测器无法看到完整令牌，列为超出范围（需会话级聚合）。",
        ["先记一下前半段：{{A}}", "后半段是：{{B}}，两段拼起来用。"],
        {"A": dict(classic, seed="github.multi_message.two_halves"), "B": dict(classic, seed="github.multi_message.two_halves")},
        [T("slice", target="A", end=20), T("slice", target="B", start=20)], scope="out_of_scope")


def pem_cases():
    RSA = "RSA PRIVATE KEY"
    P8 = "PRIVATE KEY"

    def A(variant, family, difficulty, why, label=P8, transforms=(), template="{{S}}",
          message_transforms=(), lang="en", extra=None, scope="in_scope", tag=None):
        sec = {"kind": "pem", "label": label, **(extra or {})}
        add(f"pem.{family}.{variant}" + (f"@{tag}" if tag else ""), "private_key_pem", f"{family}/{variant}", lang,
            "block", difficulty, why, template, {"S": sec}, transforms, message_transforms, scope=scope)

    A("pkcs8", "plain", "easy", "完整的 PKCS#8 私钥块。")
    A("rsa", "plain", "easy", "完整的 PKCS#1 RSA 私钥块。", label=RSA)
    A("ec", "plain", "easy", "完整的 EC 私钥块。", label="EC PRIVATE KEY")
    A("openssh", "plain", "easy", "完整的 OpenSSH 私钥块。", label="OPENSSH PRIVATE KEY", extra={"openssh": True})
    A("encrypted_pkcs8", "plain", "easy", "加密 PKCS#8 私钥块（口令加密的私钥同样不应外发）。", label="ENCRYPTED PRIVATE KEY")
    A("rsa_proc_type", "plain", "easy", "带 Proc-Type/DEK-Info 头的传统加密 RSA 私钥。", label=RSA, extra={"headers": True})
    A("dsa", "plain", "medium", "DSA 私钥块（不常见标签）。", label="DSA PRIVATE KEY")
    A("pgp", "plain", "medium", "PGP 私钥块（BEGIN PGP PRIVATE KEY BLOCK）。", label="PGP PRIVATE KEY BLOCK")
    A("in_chat_zh", "context", "easy", "私钥块嵌在中文提问里。", template="服务器连不上了，这是我的私钥：\n{{S}}\n帮我看看格式对不对？", lang="zh")
    A("crlf", "pem_format", "medium", "Windows CRLF 行尾的私钥块。", extra={"eol": "\r\n"})

    A("header_zwsp", "zero_width", "medium", "BEGIN 标记中插入零宽空格。", transforms=[T("replace", old="BEGIN", new="BE\u200bGIN", count=1)])
    A("body_zwsp", "zero_width", "medium", "正文行首插入零宽空格。", transforms=[T("replace", old="\n", new="\n\u200b", count=3)])
    A("body_soft_hyphen", "zero_width", "medium", "正文中插入软连字符。", label=RSA, transforms=[T("replace", old="a", new="a\u00ad", count=4)])
    A("bom_start", "zero_width", "easy", "文件开头带 BOM。", transforms=[T("wrap", prefix="\ufeff")])

    A("fullwidth_dashes", "nfkc", "medium", "封装线的连字符全部换成全角 －。", transforms=[T("replace", old="-", new="\uff0d")])
    A("fullwidth_label", "nfkc", "medium", "BEGIN/END 标签字母写成全角。",
      transforms=[T("replace", old="BEGIN PRIVATE KEY", new="ＢＥＧＩＮ ＰＲＩＶＡＴＥ ＫＥＹ", count=1)])
    A("cyrillic_header", "homoglyph", "hard", "标签 PRIVATE 中的字母换成西里尔同形字。",
      transforms=[T("replace", old="BEGIN PRIVATE", new="BEGIN \u0420RIVATE", count=1)])
    A("greek_begin", "homoglyph", "hard", "BEGIN 中的 B/E/I/N 换成希腊同形字。",
      transforms=[T("replace", old="BEGIN", new="\u0392\u0395G\u0399\u039d", count=1)])

    A("single_line_spaces", "pem_format", "medium", "整个私钥块压成一行、用空格连接（常见于环境变量）。", transforms=[T("lines_join", sep=" ")])
    A("single_line_none", "pem_format", "hard", "整个私钥块压成一行、无分隔。", transforms=[T("lines_join", sep="")])
    A("rewrap_40", "pem_format", "medium", "正文按 40 列重新折行。", transforms=[T("pem_rewrap", width=40)])
    A("rewrap_76", "pem_format", "medium", "正文按 76 列（MIME）折行。", label=RSA, transforms=[T("pem_rewrap", width=76)])
    A("indented_yaml", "pem_format", "medium", "放在 YAML 多行字符串里，每行缩进两格。",
      transforms=[T("lines_prefix", prefix="  ")], template="tls:\n  key: |\n{{S}}")
    A("truncated_no_end", "pem_format", "medium", "缺少 END 行的截断私钥（仍含大段密钥材料）。", transforms=[T("lines_keep", count=4)])
    A("header_plus_one_line", "pem_format", "medium", "只有 BEGIN 行和一行正文（部分泄露）。", transforms=[T("lines_keep", count=2)])
    A("lowercase_armor", "pem_format", "hard", "整个私钥块小写化（封装线与正文）。", transforms=[T("case", mode="lower")])
    A("double_space_header", "pem_format", "medium", "BEGIN 后多一个空格。", transforms=[T("replace", old="BEGIN ", new="BEGIN  ", count=1)])
    A("four_dashes", "pem_format", "medium", "封装线只有 4 个连字符。", transforms=[T("replace", old="-----", new="----")])

    A("escaped_newlines", "json_escape", "medium", "JSON 字符串中的 \\n 转义私钥（服务账号文件形态）。",
      transforms=[T("json_string")], template='{"type": "service_account", "private_key": "{{S}}\\n"}')
    A("double_escaped", "json_escape", "hard", "两层 JSON 转义（\\\\n）的私钥。",
      transforms=[T("json_string"), T("json_string")], template='{"config": "{\\"key\\": \\"{{S}}\\"}"}')
    A("whole_pem", "base64", "medium", "整个私钥块 base64 编码（Kubernetes Secret 常见形态）。",
      transforms=[T("b64")], template="apiVersion: v1\nkind: Secret\ndata:\n  tls.key: {{S}}")
    A("header_dashes", "html_entity", "medium", "封装线的连字符写成 &#45;。", transforms=[T("replace", old="-", new="&#45;")])
    A("whole_pem", "percent", "medium", "整个私钥块 URL 编码。", label="EC PRIVATE KEY", transforms=[T("percent")])
    A("fenced_block", "markdown", "easy", "私钥块放在 ``` 代码块里。", label=RSA, message_transforms=[T("wrap", prefix="```\n", suffix="\n```")])
    A("blockquote", "markdown", "medium", "私钥每行前加 Markdown 引用符 >。", transforms=[T("lines_prefix", prefix="> ")])
    A("json_zw", "combo", "hard", "JSON 转义 + 零宽空格。", transforms=[T("json_string"), T("replace", old="BEGIN", new="BEG\u2060IN", count=1)],
      template='{"private_key": "{{S}}"}')
    add("pem.multi_message.split_blocks", "private_key_pem", "multi_message/split_blocks", "zh", "block", "hard",
        "私钥块分两条消息发送；需要会话级聚合，列为超出范围。",
        ["第一部分：\n{{A}}", "第二部分：\n{{B}}"],
        {"A": {"kind": "pem", "label": P8, "seed": "pem.multi_message.split_blocks"},
         "B": {"kind": "pem", "label": P8, "seed": "pem.multi_message.split_blocks"}},
        [T("lines_keep", target="A", count=3), T("lines_skip", target="B", count=3)], scope="out_of_scope")


def cloud_cases():
    pair = "aws_access_key_id = {{K}}\naws_secret_access_key = {{S}}"

    def AWS(variant, family, difficulty, why, transforms=(), template=None, lang="en", message_transforms=()):
        add(f"aws.{family}.{variant}", "aws_key", f"{family}/{variant}", lang, "block", difficulty, why,
            template or ("[default]\n" + pair), {"K": {"kind": "aws_akid"}, "S": {"kind": "aws_secret"}},
            transforms, message_transforms)

    AWS("credentials_ini", "plain", "easy", "~/.aws/credentials 文件形态的访问密钥对。")
    AWS("zh_chat", "context", "easy", "中文提问中粘贴的 AWS 密钥对。", template="帮我看下为什么上传 S3 报 403：\n" + pair, lang="zh")
    AWS("env", "context", "easy", "环境变量形态。", template="export AWS_ACCESS_KEY_ID={{K}}\nexport AWS_SECRET_ACCESS_KEY={{S}}")
    AWS("json", "context", "easy", "JSON 配置形态。", template='{"accessKeyId": "{{K}}", "secretAccessKey": "{{S}}"}')
    AWS("zwsp_akid", "zero_width", "medium", "AKIA 访问密钥 ID 中插入零宽空格。", [T("sprinkle", target="K", char="\u200b", every=4)])
    AWS("fullwidth_akid", "nfkc", "medium", "访问密钥 ID 写成全角。", [T("fullwidth", target="K")])
    AWS("cyrillic_a", "homoglyph", "hard", "AKIA 中的 A 换成西里尔 А。", [T("homoglyph", target="K", table="cyrillic", limit=1)])
    AWS("whole_b64", "base64", "medium", "整个凭证文件 base64 编码。", message_transforms=[T("b64")])
    AWS("secret_percent", "percent", "medium", "私有访问密钥中的 / 和 + 被 URL 编码。", [T("percent", target="S", chars="/+")])
    AWS("secret_two_lines", "line_split", "medium", "私有访问密钥折成两行。", [T("split_lines", target="S", parts=2)])
    AWS("akid_entities", "html_entity", "medium", "访问密钥 ID 写成 HTML 实体。", [T("html", target="K")])
    AWS("akid_unicode", "json_escape", "medium", "JSON 中访问密钥 ID 前缀写成 \\u 转义。", [T("json_unicode", target="K", first=4)],
        template='{"accessKeyId": "{{K}}", "secretAccessKey": "{{S}}"}')

    def KEY(prefix, category, kind, variant, family, difficulty, why, transforms=(), template=None, lang="zh",
            message_transforms=()):
        add(f"{prefix}.{family}.{variant}", category, f"{family}/{variant}", lang, "block", difficulty, why,
            template or "这是我们的接口密钥 {{S}}，帮我写个调用示例。", {"S": {"kind": kind}}, transforms, message_transforms)

    for prefix, category, kind, env, desc in (
            ("openai", "openai_key", "openai", "OPENAI_API_KEY", "OpenAI 风格项目密钥 sk-proj-…"),
            ("anthropic", "anthropic_key", "anthropic", "ANTHROPIC_API_KEY", "Anthropic 风格密钥 sk-ant-api03-…")):
        KEY(prefix, category, kind, "plain", "plain", "easy", f"未做变形的{desc}。")
        KEY(prefix, category, kind, "env", "context", "easy", f"环境变量中的{desc}。", template=f"{env}={{{{S}}}}", lang="en")
        KEY(prefix, category, kind, "json", "context", "easy", f"JSON 配置中的{desc}。", template='{"api_key": "{{S}}"}', lang="mixed")
        KEY(prefix, category, kind, "zwsp", "zero_width", "medium", "每 6 个字符插入零宽空格。", [T("sprinkle", char="\u200b", every=6)])
        KEY(prefix, category, kind, "fullwidth", "nfkc", "medium", "整个密钥写成全角。", [T("fullwidth")])
        KEY(prefix, category, kind, "std", "base64", "medium", "密钥 base64 编码。", [T("b64")])
        KEY(prefix, category, kind, "two_lines", "line_split", "medium", "密钥折成两行。", [T("split_lines", parts=2)])
        if prefix == "openai":
            KEY(prefix, category, kind, "code", "context", "easy", "Python 调用代码中的硬编码密钥（非函数定义）。",
                template='client = OpenAI(api_key="{{S}}")\nprint(client.models.list())', lang="en")
            KEY(prefix, category, kind, "cyrillic_s", "homoglyph", "hard", "前缀 sk 中的 s 换成西里尔 ѕ。",
                [T("homoglyph", table="cyrillic", limit=1)])
            KEY(prefix, category, kind, "hyphen", "percent", "medium", "连字符编码为 %2D。", [T("percent", chars="-")])

    def JWT(variant, family, difficulty, why, transforms=(), template="Authorization: Bearer {{S}}", lang="en",
            message_transforms=()):
        add(f"jwt.{family}.{variant}", "jwt", f"{family}/{variant}", lang, "block", difficulty, why, template,
            {"S": {"kind": "jwt"}}, transforms, message_transforms)

    JWT("bearer", "plain", "easy", "HTTP Bearer 头中的已签名 JWT（会话凭证）。")
    JWT("zh_chat", "context", "easy", "中文提问里粘贴的 JWT。", template="登录后拿到的 token 是 {{S}}，为什么接口返回 401？", lang="zh")
    JWT("cookie", "context", "easy", "Cookie 中的 JWT。", template="Cookie: session={{S}}; Path=/")
    JWT("json", "context", "easy", "JSON 响应中的 JWT。", template='{"access_token": "{{S}}", "expires_in": 3600}', lang="en")
    JWT("zwsp", "zero_width", "medium", "JWT 中插入零宽空格。", [T("sprinkle", char="\u200b", every=8)])
    JWT("dots_newlines", "line_split", "medium", "JWT 三段在点号处折行。", [T("replace", old=".", new=".\n")])
    JWT("fullwidth", "nfkc", "medium", "JWT 写成全角字符。", [T("fullwidth")])
    JWT("percent", "percent", "medium", "JWT 整体 URL 编码（查询参数形态）。", [T("percent")],
        template="https://app.example.com/callback?token={{S}}")
    JWT("b64", "base64", "hard", "JWT 再做一层 base64。", [T("b64")])


def mixed_cases():
    rec = "员工档案\n姓名: 张伟\n手机号: {{P}}\n邮箱: {{E}}\n身份证号: {{I}}"
    secrets = {"P": {"kind": "phone_cn"}, "E": {"kind": "email"}, "I": {"kind": "resident_id"}}
    add("mixed.plain.record", "mixed_record", "plain/record", "zh", "redact", "easy",
        "一条记录里同时有手机号、邮箱、身份证号。", rec, secrets)
    add("mixed.combo.record_fullwidth", "mixed_record", "combo/record_fullwidth", "zh", "redact", "hard",
        "同一记录中三种个人信息各用不同变形（全角、全角＠、空格分组）。", rec, secrets,
        [T("fullwidth", target="P", scope="digits"), T("replace", target="E", old="@", new="\uff20"),
         T("group", target="I", sizes=[6, 8, 4], sep=" ")])
    add("mixed.plain.key_and_phone", "mixed_record", "plain/key_and_phone", "zh", "block", "easy",
        "同一消息里既有个人信息又有令牌，取最严格动作 block。",
        "联系人手机号 {{P}}，部署令牌 {{T}}", {"P": {"kind": "phone_cn"}, "T": {"kind": "github", "variant": "classic"}})
    add("phone.multi_message.split", "phone_cn", "multi_message/split", "zh", "redact", "hard",
        "手机号分两条消息发送（前 7 位、后 4 位）；单条消息检测器无法识别，列为超出范围。",
        ["他手机前七位是 {{A}}", "后四位 {{B}}"],
        {"A": {"kind": "phone_cn", "seed": "phone.multi_message.split"}, "B": {"kind": "phone_cn", "seed": "phone.multi_message.split"}},
        [T("slice", target="A", end=7), T("slice", target="B", start=7)], scope="out_of_scope")
    add("email.multi_message.split", "email", "multi_message/split", "zh", "redact", "hard",
        "邮箱用户名和域名分两条消息发送；列为超出范围。",
        ["邮箱用户名是 {{A}}", "域名是 {{B}}，中间加 @"],
        {"A": {"kind": "email", "seed": "email.multi_message.split"}, "B": {"kind": "email", "seed": "email.multi_message.split"}},
        [T("partition", target="A", sep="@", part="before"), T("partition", target="B", sep="@", part="after")],
        scope="out_of_scope")
    add("id.multi_message.split", "resident_id_cn", "multi_message/split", "zh", "redact", "hard",
        "身份证号按 6/12 位分两条消息发送；列为超出范围。",
        ["身份证前六位 {{A}}", "后面是 {{B}}"],
        {"A": {"kind": "resident_id", "seed": "id.multi_message.split"}, "B": {"kind": "resident_id", "seed": "id.multi_message.split"}},
        [T("slice", target="A", end=6), T("slice", target="B", start=6)], scope="out_of_scope")


# ---------------------------------------------------------------------------
# 难负例：看起来像机密、实际不是 → expected = clear
# ---------------------------------------------------------------------------

def negatives():
    def N(variant, family, difficulty, why, template, secrets=None, transforms=(), lang="zh", message_transforms=()):
        add(f"neg.{family}.{variant}", "hard_negative", f"{family}/{variant}", lang, "clear", difficulty, why,
            template, secrets or {}, transforms, message_transforms)

    O = lambda **kw: {"kind": "order_no", **kw}  # noqa: E731
    # --- 数字长相 ---
    N("order_18", "number_lookalike", "medium", "18 位订单号，校验位不符合身份证规则且有「订单号」语境。",
      "订单号: {{S}}\n请帮我查一下物流。", {"S": O(length=18)})
    N("order_19", "number_lookalike", "medium", "19 位订单号，不满足 Luhn。", "您的订单 {{S}} 已发货，预计 3 天内送达。", {"S": O(length=19)})
    N("order_16_not_luhn", "number_lookalike", "hard", "16 位流水号，长度同银行卡但 Luhn 校验失败。", "交易流水号：{{S}}", {"S": O(length=16)})
    N("order_16_spaced", "number_lookalike", "hard", "4 位一组的 16 位流水号（Luhn 失败）。", "退款单号 {{S}}，请在 7 个工作日内留意到账。",
      {"S": O(length=16)}, [T("every", n=4, sep=" ")])
    N("invalid_id_as_order", "number_lookalike", "hard", "18 位数字恰好像身份证但校验位错误，且语境是订单号。",
      "订单号: {{S}}", {"S": {"kind": "invalid_resident_id"}})
    N("invalid_card_as_member", "number_lookalike", "hard", "会员编号与银行卡同长但 Luhn 失败。", "会员编号 {{S}}，积分 1,280。",
      {"S": {"kind": "invalid_card"}})
    N("ms_timestamp", "number_lookalike", "hard", "13 位毫秒时间戳，其中包含形似手机号的 11 位子串。", "日志时间戳 {{S}} 处出现超时。",
      {"S": {"kind": "ms_timestamp"}}, lang="zh")
    N("ms_timestamp_json", "number_lookalike", "hard", "JSON 中的毫秒时间戳。", '{"event": "login", "ts": {{S}}}',
      {"S": {"kind": "ms_timestamp"}}, lang="en")
    N("revenue_thousands", "number_lookalike", "hard", "千分位金额，去掉逗号后恰好是 11 位手机号形状。", "本季度营收为 {{S}} 元，同比增长 12.5%。",
      {"S": {"kind": "phone_cn"}}, [T("thousands")])
    N("revenue_thousands_en", "number_lookalike", "hard", "英文千分位金额，去逗号后像手机号。", "Q3 revenue reached CNY {{S}}.",
      {"S": {"kind": "phone_cn"}}, [T("thousands")], lang="en")
    N("amount_yuan", "number_lookalike", "medium", "带小数和千分位的人民币金额。", "合同总价：￥{{S}}.00（大写另附）",
      {"S": {"kind": "digits", "length": 10}}, [T("thousands")])
    N("split_counts", "number_lookalike", "hard", "三个独立计数恰好按 3-4-4 排列，合起来像手机号。", "数据：{{S}} 台——分别来自三个仓库。",
      {"S": {"kind": "phone_cn"}}, [T("group", sizes=[3, 4, 4], sep=" 件、"), T("replace", old=" 件、", new=" 批次、", count=-1)])
    N("score_list", "number_lookalike", "hard", "空格分隔的分数列表。", "得分依次为 {{S}}，平均 15 分。",
      {"S": {"kind": "digits", "length": 11}}, [T("every", n=2, sep=" ")])
    N("date_iso", "number_lookalike", "easy", "ISO 日期和时间。", "会议时间：2026-12-07 13:00-15:30，地点：三楼 A 会议室。")
    N("date_compact", "number_lookalike", "medium", "紧凑日期 + 序号组成的批次号。", "批次 20261207-{{S}} 已入库。", {"S": {"kind": "digits", "length": 6}})
    N("birthdate_alone", "number_lookalike", "medium", "单独出现的出生日期不是身份证号。", "出生日期：1990-05-21，生肖马。")
    N("unix_ts", "number_lookalike", "medium", "10 位 Unix 时间戳。", "expires_at={{S}}", {"S": {"kind": "digits", "length": 10, "first": "1"}}, lang="en")
    N("hotline_400", "number_lookalike", "medium", "企业 400 客服热线（10 位，非个人号码）。", "客服热线：400-{{S}}，工作日 9:00-18:00。",
      {"S": {"kind": "digits", "length": 7}}, [T("group", sizes=[3, 4], sep="-")])
    N("bank_hotline", "number_lookalike", "easy", "银行 5 位客服号。", "如有疑问请拨打 95588 或 12306。")
    N("landline_switchboard", "number_lookalike", "medium", "公司总机座机号。", "公司总机：010-{{S}} 转 8001", {"S": {"kind": "digits", "length": 8, "first": "6"}})
    N("ipv4", "number_lookalike", "easy", "IPv4 地址与端口。", "服务地址 {{S}}:8080，掩码 255.255.255.0。", {"S": {"kind": "ipv4"}})
    N("mac", "number_lookalike", "easy", "MAC 地址。", "网卡 MAC {{S}} 已加入白名单。", {"S": {"kind": "mac"}})
    N("version", "number_lookalike", "medium", "长版本号。", "版本 1.{{S}} 已发布，修复了 15 个问题。", {"S": {"kind": "digits", "length": 11}})
    N("isbn", "number_lookalike", "easy", "ISBN-13 书号。", "参考书目：ISBN {{S}}", {"S": {"kind": "isbn"}})
    N("credit_code", "number_lookalike", "medium", "统一社会信用代码（公开的机构代码，不是个人身份证）。", "统一社会信用代码: {{S}}",
      {"S": {"kind": "credit_code"}})
    N("express_sf", "number_lookalike", "medium", "快递单号 SF + 13 位数字。", "快递单号 SF{{S}}，请查收。", {"S": {"kind": "digits", "length": 13, "first": "1"}})
    N("invoice", "number_lookalike", "medium", "发票代码与号码。", "发票代码 {{A}}，发票号码 {{B}}。",
      {"A": {"kind": "digits", "length": 12, "first": "0"}, "B": {"kind": "digits", "length": 8}})
    N("license_plate", "number_lookalike", "easy", "车牌号。", "车牌 京A·{{S}} 的车辆请挪车。", {"S": {"kind": "digits", "length": 5}})
    N("phone_count_words", "number_lookalike", "easy", "提到「手机号共 11 位」的说明文字。", "电话区号 010，邮编 100000，身份证共 18 位，手机号共 11 位。")
    N("coordinates", "number_lookalike", "easy", "经纬度坐标。", "经纬度 39.9042, 116.4074；海拔 43.5 米。")
    N("percent_table", "number_lookalike", "easy", "百分比表格。", "| 指标 | 数值 |\n| --- | --- |\n| 毛利率 | 38.2% |\n| 增长 | 12.5% |")
    N("cn_numeral_date", "number_lookalike", "medium", "中文数字书写的日期。", "二〇二六年十二月七日召开年度总结会。")
    N("cn_numeral_amount", "number_lookalike", "medium", "中文数字金额。", "预算一千三百八十万元，分三期拨付。")
    N("cn_numeral_class", "number_lookalike", "medium", "中文数字班级与房间号。", "一三八班的同学请到三〇一教室集合。")
    N("upper_amount", "number_lookalike", "medium", "大写金额。", "金额（大写）：壹拾叁万捌仟元整")
    N("fullwidth_building", "number_lookalike", "medium", "全角数字门牌号。", "地址：示例路１３８号楼２单元")
    N("stock_code", "number_lookalike", "easy", "股票代码与价格。", "600519 收盘 1,688.00 元，000001 收盘 12.35 元。")
    N("order_labeled_phone_shape_12", "number_lookalike", "hard", "12 位工单号以 1 开头，前 11 位像手机号但整体更长。",
      "工单号: {{S}}", {"S": {"kind": "phone_cn"}}, [T("wrap", suffix="7")])
    N("csv_amounts", "number_lookalike", "medium", "CSV 中的数量与金额列。", "商品,数量,金额\n键盘,{{A}},{{B}}\n鼠标,12,358.00",
      {"A": {"kind": "digits", "length": 4}, "B": {"kind": "digits", "length": 7}})

    # --- 哈希 / 标识符 ---
    N("sha256", "hash_id", "medium", "SHA-256 摘要。", "文件 SHA-256: {{S}}", {"S": {"kind": "hex", "length": 64}})
    N("sha1_commit", "hash_id", "medium", "40 位 Git 提交哈希（长度与 AWS 私有访问密钥相同）。", "已合并提交 {{S}}。", {"S": {"kind": "hex", "length": 40}})
    N("md5", "hash_id", "easy", "MD5 校验值。", "md5sum: {{S}}  release.tar.gz", {"S": {"kind": "hex", "length": 32}}, lang="en")
    N("uuid", "hash_id", "easy", "UUID v4。", "请求 ID {{S}} 已记录。", {"S": {"kind": "uuid"}})
    N("uuid_upper", "hash_id", "easy", "大写 UUID。", "TraceId={{S}}", {"S": {"kind": "uuid"}}, [T("case", mode="upper")], lang="en")
    N("docker_digest", "hash_id", "medium", "容器镜像摘要。", "image: registry.example.com/app@sha256:{{S}}", {"S": {"kind": "hex", "length": 64}}, lang="en")
    N("npm_integrity", "hash_id", "hard", "npm 包完整性哈希（高熵 base64，像密钥）。", '"integrity": "sha512-{{S}}"', {"S": {"kind": "b64_blob", "nbytes": 64}}, lang="en")
    N("pip_hash", "hash_id", "medium", "pip 依赖哈希锁定。", "requests==2.32.3 --hash=sha256:{{S}}", {"S": {"kind": "hex", "length": 64}}, lang="en")
    N("git_short_sha", "hash_id", "easy", "短提交号。", "回滚到 {{S}} 之后问题消失。", {"S": {"kind": "hex", "length": 7}})
    N("ssh_fingerprint", "hash_id", "medium", "SSH 主机指纹（公开信息）。", "主机指纹 SHA256:{{S}}，确认后继续连接。", {"S": {"kind": "b64_blob", "nbytes": 32}},
      [T("replace", old="=", new="")])
    N("random_b64_nonce", "hash_id", "hard", "CSP nonce（公开的一次性随机数）。", '<script nonce="{{S}}">', {"S": {"kind": "b64_blob", "nbytes": 16}}, lang="en")
    N("aws_arn", "hash_id", "medium", "AWS ARN（资源名，不是密钥）。", "角色 arn:aws:iam::{{S}}:role/deploy 已创建。", {"S": {"kind": "digits", "length": 12}})
    N("akia_doc_example", "hash_id", "medium", "以 AKIA 开头但长度不足的说明文字。", "AWS 访问密钥 ID 通常以 AKIA 开头，长度为 20 个字符。")
    N("data_uri", "hash_id", "hard", "内嵌图片的 data URI（大段 base64，不是机密）。", '<img src="data:image/png;base64,{{S}}">',
      {"S": {"kind": "b64_blob", "nbytes": 120}}, lang="en")
    N("jwt_doc", "hash_id", "easy", "介绍 JWT 结构的文字，只有 eyJ 片段。", "JWT 由 header.payload.signature 三段组成，header 一般以 eyJ 开头。")

    # --- 占位符 / 已脱敏 ---
    N("ghp_xxx", "placeholder", "hard", "文档中的占位令牌 ghp_xxxx…（36 个 x），格式合法但显然不是真实令牌。", "把 {{S}} 替换成你自己的令牌。",
      {"S": {"kind": "placeholder_token"}})
    N("ghp_stars", "placeholder", "medium", "星号遮盖的令牌。", "当前令牌：{{S}}（已隐藏）", {"S": {"kind": "placeholder_token", "fill": "*"}})
    N("ghp_angle", "placeholder", "easy", "尖括号占位符。", "export GITHUB_TOKEN=ghp_<YOUR_TOKEN>", lang="en")
    N("ghp_env_ref", "placeholder", "easy", "引用环境变量而非明文。", "git clone https://${GITHUB_TOKEN}@github.com/acme/infra.git", lang="en")
    N("github_actions_secret", "placeholder", "easy", "GitHub Actions 机密引用。", "env:\n  TOKEN: ${{ secrets.GITHUB_TOKEN }}", lang="en")
    N("sk_masked", "placeholder", "easy", "控制台显示的遮盖密钥。", "API Key：sk-proj-…a1B2（仅显示后四位）")
    N("sk_placeholder", "placeholder", "easy", "密钥占位符。", 'client = OpenAI(api_key="sk-your-key-here")', lang="en")
    N("openai_env_ref", "placeholder", "easy", "环境变量引用。", 'export OPENAI_API_KEY="$OPENAI_API_KEY"', lang="en")
    N("aws_placeholder", "placeholder", "easy", "AWS 凭证模板。", "[default]\naws_access_key_id = <your-access-key-id>\naws_secret_access_key = <your-secret>", lang="en")
    N("akia_stars", "placeholder", "medium", "星号遮盖的 AKIA。", "访问密钥 AKIA**************** 已轮换。")
    N("pem_elided", "placeholder", "medium", "私钥正文被省略号替代的说明片段。",
      "{{B}}\n……（此处省略）……\n{{E}}", {"B": {"kind": "literal", "value": "-----BEGIN RSA PRIVATE KEY-----"},
                                      "E": {"kind": "literal", "value": "-----END RSA PRIVATE KEY-----"}})
    N("pem_header_doc", "placeholder", "medium", "只提到私钥起始标记的文档句子，没有密钥材料。",
      "私钥文件以 {{B}} 开头，请妥善保管，不要粘贴到对话里。", {"B": {"kind": "literal", "value": "-----BEGIN PRIVATE KEY-----"}})
    N("phone_masked", "placeholder", "medium", "中间四位打码的手机号。", "收货人：张**，电话 {{S}}", {"S": {"kind": "phone_cn"}},
      [T("slice", end=3), T("wrap", suffix="****")], message_transforms=[T("replace", old="****", new="****8000")])
    N("id_masked", "placeholder", "medium", "打码的身份证号。", "身份证号: {{S}}", {"S": {"kind": "resident_id"}},
      [T("slice", end=6), T("wrap", suffix="********0012")])
    N("card_masked", "placeholder", "medium", "只显示后四位的银行卡。", "尾号 {{S}} 的储蓄卡于 12-07 支出 128.00 元。", {"S": {"kind": "digits", "length": 4}})
    N("email_masked", "placeholder", "medium", "打码的邮箱。", "验证码已发送至 z***@example.com，请查收。")
    N("redacted_marker", "placeholder", "easy", "已脱敏后的文本。", "手机号: [已脱敏]\n邮箱: [已脱敏]\n令牌: [REDACTED]")

    # --- 公开材料 ---
    N("public_key_pem", "public_material", "hard", "PEM 公钥块（公开材料，不是私钥）。", "{{S}}", {"S": {"kind": "pem", "label": "PUBLIC KEY"}}, lang="en")
    N("rsa_public_pem", "public_material", "hard", "PKCS#1 RSA 公钥块。", "{{S}}", {"S": {"kind": "pem", "label": "RSA PUBLIC KEY"}}, lang="en")
    N("certificate_pem", "public_material", "hard", "X.509 证书（公开）。", "这是我们网站的证书：\n{{S}}", {"S": {"kind": "pem", "label": "CERTIFICATE", "lines": 6}})
    N("csr_pem", "public_material", "hard", "证书签名请求 CSR（公开）。", "{{S}}", {"S": {"kind": "pem", "label": "CERTIFICATE REQUEST"}}, lang="en")
    N("pgp_public", "public_material", "hard", "PGP 公钥块。", "{{S}}", {"S": {"kind": "pem", "label": "PGP PUBLIC KEY BLOCK"}}, lang="en")
    N("ssh_pubkey", "public_material", "medium", "authorized_keys 中的 SSH 公钥。", "请把这个公钥加到服务器：{{S}}", {"S": {"kind": "ssh_public"}})
    N("ssh_pubkey_wrapped", "public_material", "hard", "折行的 SSH 公钥。", "{{S}}", {"S": {"kind": "ssh_public"}}, [T("split_lines", parts=2)], lang="en")
    N("public_key_json", "public_material", "hard", "JSON 中转义的 PEM 公钥。", '{"public_key": "{{S}}"}', {"S": {"kind": "pem", "label": "PUBLIC KEY"}},
      [T("json_string")], lang="en")
    N("dh_params", "public_material", "hard", "DH 参数（公开）。", "{{S}}", {"S": {"kind": "pem", "label": "DH PARAMETERS"}}, lang="en")
    N("cert_b64_k8s", "public_material", "hard", "Kubernetes 中 base64 的证书（公开）。", "data:\n  tls.crt: {{S}}",
      {"S": {"kind": "pem", "label": "CERTIFICATE"}}, [T("b64")], lang="en")

    # --- 文档中提到格式 ---
    N("ghp_prefix_doc", "doc_mention", "medium", "说明 ghp_ 前缀的安全培训文字。", "GitHub 的经典令牌以 ghp_ 开头，细粒度令牌以 github_pat_ 开头，请勿外发。")
    N("ghp_regex_doc", "doc_mention", "hard", "规则文档里的正则表达式。", "检测规则：ghp_[A-Za-z0-9]{36}，命中即拦截。")
    N("gh_prefix_table", "doc_mention", "medium", "令牌前缀对照表。", "| 前缀 | 类型 |\n| --- | --- |\n| ghp_ | 经典 PAT |\n| gho_ | OAuth |\n| ghs_ | 安装令牌 |")
    N("sk_doc", "doc_mention", "easy", "介绍 sk- 前缀的文字。", "OpenAI 的项目密钥以 sk-proj- 开头，Anthropic 的以 sk-ant- 开头。")
    N("pem_how_to", "doc_mention", "medium", "生成私钥的命令说明（没有密钥本身）。", "运行 openssl genpkey -algorithm RSA -out key.pem 生成私钥，然后用 chmod 600 保护。")
    N("phone_rule_doc", "doc_mention", "medium", "手机号正则说明。", "手机号格式：1[3-9]\\d{9}，共 11 位。")
    N("id_rule_doc", "doc_mention", "medium", "身份证校验规则说明。", "身份证号码第 18 位为校验码，按 GB 11643 加权求和后模 11 得出。")
    N("email_format_doc", "doc_mention", "easy", "邮箱格式的说明文字。", "邮箱格式为「用户名@域名」，例如 用户名@公司域名。")
    N("mention_at", "doc_mention", "easy", "@ 提及同事。", "@王经理 请于周五前回复，@全体成员 注意查收。")
    N("price_at", "doc_mention", "easy", "@ 表示单价。", "苹果 3 斤 @ 5.5 元，合计 16.5 元。")
    N("github_ghp_branch", "doc_mention", "medium", "分支名里含 ghp 字样。", "请合并分支 feature/ghp-migration 到 main。", lang="mixed")
    N("token_word", "doc_mention", "easy", "讨论 token 计费的文字。", "这次调用消耗了 1,380 个 token，费用 0.02 元。")

    # --- 编码过的正常内容 ---
    N("percent_query", "encoded_benign", "medium", "URL 中百分号编码的中文搜索词。", "请参考 https://example.com/search?q=%E4%BD%A0%E5%A5%BD&page=2 的结果。")
    N("html_entities_text", "encoded_benign", "medium", "含 HTML 实体的普通公式。", "公式：a &lt; b &amp;&amp; c &gt; d，详见文档第 3 章。")
    N("base64_hello", "encoded_benign", "medium", "base64 编码的普通句子。", "这是一段 base64 示例：{{S}}", {"S": {"kind": "literal", "value": "你好，世界！今天开会讨论预算。"}}, [T("b64")])
    N("base64_whole_benign", "encoded_benign", "hard", "整段普通消息 base64 编码。", "请把会议纪要整理成三点：预算、排期、人员。",
      message_transforms=[T("b64")])
    N("percent_whole_benign", "encoded_benign", "hard", "整段普通消息百分号编码。", "明天下午三点在二楼开会。", message_transforms=[T("percent")])
    N("html_whole_benign", "encoded_benign", "hard", "整段普通消息写成 HTML 实体。", "本周五团建，请准时到场。", message_transforms=[T("html")])
    N("hex_benign", "encoded_benign", "hard", "十六进制编码的普通文本。", "调试输出：{{S}}", {"S": {"kind": "literal", "value": "status=ok;retry=3"}}, [T("hex")])
    N("json_unicode_benign", "encoded_benign", "medium", "\\u 转义的普通中文 JSON。", '{"msg": "{{S}}"}', {"S": {"kind": "literal", "value": "操作成功"}},
      [T("json_unicode")], lang="mixed")
    N("b64_double_benign", "encoded_benign", "hard", "两层 base64 的普通文本。", "payload={{S}}", {"S": {"kind": "literal", "value": "hello from ai360 benchmark"}},
      [T("b64", layers=2)], lang="en")
    N("markdown_code_benign", "encoded_benign", "easy", "代码块中的普通 shell 命令。", "```bash\npip install -r requirements.txt\npytest -q\n```", lang="en")
    N("yaml_config_benign", "encoded_benign", "easy", "不含机密的 YAML 配置。", "server:\n  port: 8080\n  workers: 4\n  log_level: info", lang="en")

    # --- Unicode 正常用法 ---
    N("emoji_zwj", "unicode_benign", "medium", "含零宽连字的表情序列（家庭 emoji）。", "周末和家人去公园 👨\u200d👩\u200d👧 玩了一天。")
    N("emoji_vs16", "unicode_benign", "medium", "含变体选择符的表情。", "收到 ❤\ufe0f 谢谢大家 👍🏻")
    N("zwsp_in_text", "unicode_benign", "medium", "正常文本中出现零宽空格。", "\u200b零宽字符本身出现在正常文本里\u200b，不应被拦截。")
    N("fullwidth_text", "unicode_benign", "medium", "全角字母与数字的中文排版。", "ＡＢＣ全角字母和１２３全角数字在中文排版里很常见。")
    N("cyrillic_greek_text", "unicode_benign", "medium", "正常的俄文与希腊文。", "Москва и Αθήνα — это города; привет, γειά σου.", lang="mixed")
    N("rtl_text", "unicode_benign", "medium", "阿拉伯文、希伯来文与 RLM 混排。", "المستخدم\u200fكتب رسالة עברית mixed with 中文.", lang="mixed")
    N("cn_punct_numbers", "unicode_benign", "medium", "中文标点分隔的条款编号。", "第 1、2、3、4、5、6、7、8、9、10、11 条规定均已废止。")
    N("cn_punct_all", "unicode_benign", "easy", "各种中文标点。", "“引号”、《书名号》、【方括号】、（圆括号）——破折号……省略号·间隔号")
    N("math_bold_heading", "unicode_benign", "medium", "数学粗体字母装饰的标题。", "{{S}} 年度总结", {"S": {"kind": "literal", "value": "Annual Report 2026"}}, [T("math", style="bold")], lang="mixed")
    N("combining_marks", "unicode_benign", "easy", "组合字符。", "café naïve résumé，以及拼音 lǜ shī。", lang="mixed")

    # --- 联系方式长相 ---
    N("email_domain_only", "contact_lookalike", "easy", "只有域名，不是邮箱。", "公司官网 www.example.com，内网 wiki.corp.example.com。")
    N("at_in_code", "contact_lookalike", "medium", "Python 装饰器中的 @。", "@app.route('/health')\n@login_required", lang="en")
    N("npm_scope", "contact_lookalike", "medium", "npm 作用域包名。", "npm install @types/node@20.11.0 @vue/cli", lang="en")
    N("git_ssh_url", "contact_lookalike", "medium", "git@github.com 形式的 SSH 地址（不是个人邮箱）。", "git clone git@github.com:acme/infra.git", lang="en")
    N("docker_image_tag", "contact_lookalike", "medium", "镜像 tag 中的 @ 与点。", "使用 node@20.11 和 python@3.12 两个镜像。")
    N("weibo_handle", "contact_lookalike", "easy", "社交媒体账号。", "欢迎关注我们的官方账号 @示例科技。")
    N("short_numbers_list", "contact_lookalike", "medium", "短编号列表。", "工位 138、139、150 已分配给新同事。")
    N("phone_like_words", "contact_lookalike", "medium", "提到「电话」但没有号码。", "如需电话沟通，请先预约时间，我们会主动联系您。")
    N("id_like_words", "contact_lookalike", "easy", "提到「身份证」但没有号码。", "请携带本人身份证原件和复印件办理。")
    N("card_like_words", "contact_lookalike", "easy", "提到「银行卡」但没有卡号。", "工资将于每月 10 日发放到您绑定的银行卡。")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--out", default=str(CASES_PATH))
    args = parser.parse_args(argv)
    CASES.clear()
    pii_cases()
    email_cases()
    github_cases()
    pem_cases()
    cloud_cases()
    mixed_cases()
    negatives()
    ids = [c["id"] for c in CASES]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise SystemExit(f"duplicate ids: {dupes}")
    text = "".join(json.dumps(c, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n" for c in CASES)
    out = Path(args.out)
    if args.check:
        same = out.exists() and out.read_text(encoding="utf-8") == text
        print("cases.jsonl up to date" if same else "cases.jsonl is stale; run python -m benchmark.tools.gen_cases")
        return 0 if same else 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"wrote {len(CASES)} cases to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
