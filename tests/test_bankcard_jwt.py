"""Bank card numbers, JWTs and documentation-placeholder GitHub tokens.

Every card number and token here is synthesized at run time from a fixed seed,
so the repository never contains a realistic full card number or credential.
"""
import base64
import json
import random
import string

import pytest

import m1_text_classification as m
from m1_text_classification import ClassificationOutcome as O

RNG_SEED = 20261207
BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase


def luhn_digit(partial):
    total = 0
    for index, char in enumerate(reversed(partial)):
        value = int(char)
        if index % 2 == 0:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return str((10 - total % 10) % 10)


def pan(prefix, length, seed, *, valid=True):
    rng = random.Random(f"{RNG_SEED}:{prefix}:{length}:{seed}")
    while True:
        body = prefix + "".join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
        check = luhn_digit(body)
        if not valid:
            check = str((int(check) + 1 + rng.randrange(9)) % 10)
        number = body + check
        if len(set(number)) > 1 and not m._looks_like_resident_id(number):
            return number


def group(number, sizes, sep):
    out, index = [], 0
    for size in sizes:
        out.append(number[index:index + size])
        index += size
    assert index == len(number)
    return sep.join(out)


def b64url(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt(seed, *, header=None, payload=None, signature_length=43):
    rng = random.Random(f"{RNG_SEED}:jwt:{seed}")
    header = header if header is not None else {"alg": "HS256", "typ": "JWT"}
    payload = payload if payload is not None else {"sub": str(rng.randrange(10 ** 8)), "iat": 1765000000}
    signature = "".join(rng.choice(BASE62 + "-_") for _ in range(signature_length))
    return f"{b64url(header)}.{b64url(payload)}.{signature}"


def token(prefix, length, seed):
    rng = random.Random(f"{RNG_SEED}:token:{seed}")
    return prefix + "".join(rng.choice(BASE62) for _ in range(length))


def classify(text):
    class Result:
        value = 0
    result = Result()
    m._classify_worker(result, text)
    return m._WORKER_OUTCOMES.get(result.value, O.ERROR)


# --- bank cards -------------------------------------------------------------

UNIONPAY_16 = pan("6228", 16, 1)
UNIONPAY_19 = pan("6217", 19, 2)
VISA_16 = pan("4", 16, 3)
VISA_13 = pan("4", 13, 4)
MASTERCARD_2 = pan("2231", 16, 5)
MASTERCARD_5 = pan("53", 16, 6)
AMEX = pan("37", 15, 7)
UNBRANDED_19 = pan("9558", 19, 8)  # issuer range outside the four networks


@pytest.mark.parametrize("text", [
    f"银行卡号: {UNIONPAY_16}",
    f"工资请打到我的卡{UNIONPAY_16}，谢谢。",
    f"Please wire the refund to card {UNIONPAY_19} today.",
    f'{{"payee": "张伟", "card_no": "{UNIONPAY_16}"}}',
    f"卡号 {group(UNIONPAY_16, (4, 4, 4, 4), ' ')}",
    f"{group(UNIONPAY_19, (4, 4, 4, 4, 3), '-')}",
    f"收款 {group(UNIONPAY_16, (4, 4, 4, 4), chr(0x3000))}",
    f"收款 {group(UNIONPAY_16, (4, 4, 4, 4), '、')}",
    f"visa {VISA_16}", f"{VISA_13}", f"{MASTERCARD_2}", f"MC {MASTERCARD_5}",
    f"{AMEX}",
    f"卡号: {UNBRANDED_19}",                                   # weak: card word before it
    f"debit card no. {UNBRANDED_19}",
    f"银行卡号: {group(UNIONPAY_16, (6, 8, 2), '-')}",          # irregular grouping + card word
    f"打到我的卡{UNIONPAY_16[:8]}\n{UNIONPAY_16[8:]}，谢谢",      # wrapped onto two lines
    f"打到我的卡**{UNIONPAY_16[:6]}**{UNIONPAY_16[6:]}",          # markdown split
    "银行卡号: " + UNIONPAY_16.translate(str.maketrans("0123456789", "〇一二三四五六七八九")),
    "银行卡号: " + UNIONPAY_19.translate(str.maketrans("0123456789", "零壹贰叁肆伍陆柒捌玖")),
    "银行卡号: " + "".join("〇一二三四五六七八九"[int(c)] if i % 2 else c for i, c in enumerate(UNIONPAY_16)),
])
def test_bank_card_detected(text):
    assert classify(text) is O.BANK_CARD_NUMBER
    assert m.bank_card_spans(text)


@pytest.mark.parametrize("text", [
    f"银行卡号: {pan('6228', 16, 9, valid=False)}",            # Luhn fails
    f"订单号 {UNBRANDED_19}",                                    # no card word, unknown IIN
    f"{UNBRANDED_19}",
    f"交易流水 {pan('6228', 16, 10)}0000",                       # 20-digit run
    f"SF{UNIONPAY_16}",                                         # letter-adjacent
    f"{group(pan('6228', 20, 11), (4, 4, 4, 4, 4), ' ')}",      # five groups of four
    f"{group(UNIONPAY_16, (6, 8, 2), '-')}",                   # irregular grouping, no card word
    "银行卡号: " + "0" * 16,                                     # Luhn-valid but one repeated digit
    "日志时间戳 1719178068155 处出现超时。",                      # Luhn-valid ms timestamp
    "订单号: 440305196808286294",
    "退款单号 2458 9535 7206 9213，请在 7 个工作日内留意到账。",
    "会员编号 6230584465236278，积分 1,280。",
    "本季度营收为 13,500,291,433 元。",
    "请求 ID b290c79e-84eb-421d-9b61-5b9f31f53778 已记录。",
    "文件 SHA-256: 139d0fc106e10695ee3c1b1abb069d93ed328b770c501c77a458a1d479145d4f",
    "尾号 1076 的储蓄卡于 12-07 支出 128.00 元。",
    "工资将于每月 10 日发放到您绑定的银行卡。",
    "手机号: 13800000000",
    UNIONPAY_16.translate(str.maketrans("0123456789", "〇一二三四五六七八九")),   # numerals, no card word
    "银行卡号: 一千三百八十万",
    "二〇二六年十二月七日召开年度总结会。",
])
def test_bank_card_hard_negatives(text):
    assert not m.bank_card_spans(text)
    assert classify(text) is not O.BANK_CARD_NUMBER


@pytest.mark.parametrize("sep", [" ", "-"])
def test_grouped_amex_is_fully_redacted(sep):
    # With a normalization view (PR #14) and free-text phones (PR #3) merged, the
    # view rejoins the 6+5 tail into an 11-digit phone-shaped run, so the
    # category may surface as a phone; the whole card must still be replaced.
    from m2_text_redaction import scan_redaction
    text = f"付款 {group(AMEX, (4, 6, 5), sep)} 谢谢"
    assert m.bank_card_spans(text)
    assert classify(text) in (O.BANK_CARD_NUMBER, O.CONTACT_PHONE)
    candidate, _ = scan_redaction(text)
    assert candidate == "付款 [BANK CARD REDACTED] 谢谢"
    unbranded_15 = pan("9558", 15, 14)
    assert not m.bank_card_spans(f"卡号 {unbranded_15[:4]}{sep}{unbranded_15[4:]}")  # 4 + 11 is Amex-only


def test_valid_gansu_resident_id_is_not_a_card():
    # 62xxxx resident IDs share the UnionPay prefix and length range.
    body = "620102199001011" + "23"
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check = "10X98765432"[sum(int(d) * w for d, w in zip(body, weights)) % 11]
    resident_id = body + check
    if check != "X":
        assert m._looks_like_resident_id(resident_id)
    assert not m.bank_card_spans(f"证件 {resident_id}")


def test_luhn_and_brand_helpers():
    assert m.luhn_valid(UNIONPAY_16) and not m.luhn_valid(pan("6228", 16, 12, valid=False))
    assert m.card_brand(UNIONPAY_19) == "unionpay"
    assert m.card_brand(VISA_13) == "visa"
    assert m.card_brand(MASTERCARD_2) == "mastercard"
    assert m.card_brand(AMEX) == "amex"
    assert m.card_brand(UNBRANDED_19) is None
    assert m.card_brand(pan("4", 15, 13)) is None   # Visa never issues 15 digits


def test_card_span_is_measured_in_original_text():
    text = f"收款 {group(UNIONPAY_16, (4, 4, 4, 4), ' ')} 谢谢"
    (start, end, outcome), = m.bank_card_spans(text)
    assert text[start:end] == group(UNIONPAY_16, (4, 4, 4, 4), " ")
    assert outcome is O.BANK_CARD_NUMBER


# --- JWT --------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"Authorization: Bearer {jwt(1)}",
    f"登录后拿到的 token 是 {jwt(2)}，为什么接口返回 401？",
    f"Cookie: session={jwt(3)}; Path=/",
    f'{{"access_token": "{jwt(4)}", "expires_in": 3600}}',
    jwt(5, header={"alg": "RS256", "kid": "k1"}, signature_length=342),
    jwt(6, header={"alg": "none"}, signature_length=0),
    jwt(7).replace(".", ".\n"),                                  # wrapped at the dots
])
def test_jwt_detected(text):
    assert classify(text) is O.JWT


def test_jwt_decoded_segments_from_a_normalization_view():
    header, payload, signature = jwt(8).split(".")
    decoded = ".".join((json.dumps({"alg": "HS256", "typ": "JWT"}),
                        json.dumps({"sub": "1"}), signature))
    assert m.jwt_spans(decoded)


@pytest.mark.parametrize("text", [
    "JWT 由 header.payload.signature 三段组成，header 一般以 eyJ 开头。",
    "eyJhbGciOiJIUzI1NiJ9",
    jwt(9, header={"typ": "JWT"}),                               # no alg
    jwt(10, header={"alg": ""}),
    b64url({"alg": "HS256"}) + "." + "bm90LWpzb24" + "." + "x" * 43,   # payload not JSON
    jwt(11, signature_length=8),                                 # signed alg, signature too short
    "x" + jwt(12),                                               # inside a longer identifier
    "版本 1.2.3 已发布",
])
def test_jwt_negatives(text):
    assert not m.jwt_spans(text)
    assert classify(text) is not O.JWT


def test_ghs_stateless_installation_token_keeps_its_category():
    stateless = "ghs_12345_" + jwt(13)
    assert classify(stateless) is O.GITHUB_APP_INSTALLATION_TOKEN


# --- placeholder GitHub tokens ---------------------------------------------

@pytest.mark.parametrize("text", [
    "把 ghp_" + "x" * 36 + " 替换成你自己的令牌。",
    "ghp_" + "X" * 36,
    "ghp_" + "A" * 36,
    "gho_" + "0" * 36,
    "ghp_" + "ab" * 18,
    "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz",
    "ghp_EXAMPLE" + "x" * 29,
    "ghp_" + "abcd" + "x" * 32,
    "github_pat_your_token_here_" + token("", 55, 1),
    "github_pat_" + "x" * 82,
])
def test_placeholder_tokens_are_clear(text):
    assert not m.github_token_spans(text)
    assert classify(text) is O.CLEAR


def test_random_tokens_are_never_placeholders():
    for seed in range(3000):
        assert not m.is_placeholder_secret(token("", 36, seed)[0:36]), seed
    for seed in range(500):
        assert not m.is_placeholder_secret(token("", 82, f"pat{seed}")), seed


@pytest.mark.parametrize("prefix,outcome", [
    ("ghp_", O.GITHUB_PAT), ("gho_", O.GITHUB_OAUTH_TOKEN), ("ghu_", O.GITHUB_APP_USER_TOKEN),
    ("ghr_", O.GITHUB_REFRESH_TOKEN), ("ghs_", O.GITHUB_APP_INSTALLATION_TOKEN),
])
def test_real_looking_tokens_still_detected(prefix, outcome):
    assert classify(token(prefix, 36, prefix)) is outcome


def test_demo_host_synthetic_token_is_detected():
    import m2_csv_demo_host
    value = m2_csv_demo_host.SYNTHETIC_TOKEN.decode()
    assert classify(value) is O.GITHUB_PAT
    assert m2_csv_demo_host.SAMPLES["token.csv"].count(m2_csv_demo_host.SYNTHETIC_TOKEN) == 1


# --- redaction, reason codes, UI -------------------------------------------

def test_redaction_replaces_cards_and_jwts():
    from m2_text_redaction import (BANK_CARD_REPLACEMENT, JWT_REPLACEMENT, RULE_VERSION,
                                   scan_redaction)
    spaced = group(UNIONPAY_16, (4, 4, 4, 4), " ")
    text = f"户名: 张伟\n银行卡号: {spaced}\nAuthorization: Bearer {jwt(14)}\n手机号: 13800000000"
    candidate, count = scan_redaction(text)
    assert count == 3
    assert UNIONPAY_16[:6] not in candidate and "eyJ" not in candidate
    assert BANK_CARD_REPLACEMENT in candidate and JWT_REPLACEMENT in candidate
    assert candidate.startswith("户名: 张伟\n银行卡号: [BANK CARD REDACTED]\n")
    assert RULE_VERSION.endswith("+bank-card-jwt-v1")


def test_redaction_without_supported_content_still_fails():
    from m2_text_redaction import scan_redaction
    with pytest.raises(ValueError):
        scan_redaction(f"订单号 {UNBRANDED_19}")


def test_restricted_reason_codes():
    from m1_browser_lab import _RESTRICTED_CATEGORIES, is_restricted_classification
    assert _RESTRICTED_CATEGORIES[O.JWT] == "jwt"
    assert _RESTRICTED_CATEGORIES[O.BANK_CARD_NUMBER] == "bank_card_number"
    assert is_restricted_classification(O.JWT) and is_restricted_classification(O.BANK_CARD_NUMBER)


def test_worker_codes_are_unique():
    assert m._WORKER_OUTCOMES[18] is O.JWT and m._WORKER_OUTCOMES[19] is O.BANK_CARD_NUMBER
    assert len(set(m._WORKER_OUTCOMES.values())) == len(m._WORKER_OUTCOMES)


def test_redaction_pages_describe_the_new_rules():
    import m1_managed_browser as page
    for html in (page._REDACTION_PAGE, page._ATTACHMENT_REDACTION_PAGE):
        text = html.decode("utf-8")
        assert "银行卡号：13–19 位数字须通过 Luhn 校验" in text
        assert "JWT：三段 base64url" in text
