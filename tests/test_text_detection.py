"""Span-level tests for the DLP detectors (no subprocess, fast and deterministic)."""
import pytest

from m1_text_classification import (
    ClassificationOutcome as O, cloud_key_spans, contact_spans, is_valid_resident_id,
)
from m2_text_redaction import scan_redaction


def categories(text, **kw):
    return [c for _, _, c in contact_spans(text, include_resident_id=True, include_freeform=True, **kw)]


@pytest.mark.parametrize("text", [
    "我的电话是13812345678，有事找我",
    "手机: 138 1234 5678",
    "+86 139-1234-5678",
    "call 8613912345678 now",
])
def test_freeform_phone_detected(text):
    assert O.CONTACT_PHONE in categories(text)


@pytest.mark.parametrize("text", [
    "订单号 2024113812345678901",      # longer digit run
    "版本 1.13812345678",              # decimal fraction
    "id=a13812345678",                 # glued to an identifier
    "12812345678",                     # invalid mobile prefix
])
def test_freeform_phone_negatives(text):
    assert O.CONTACT_PHONE not in categories(text)


def test_freeform_email():
    assert categories("联系 a.b+c@example.com 谢谢") == [O.CONTACT_EMAIL]
    assert categories("not an email: a@b") == []


def test_resident_id_checksum():
    assert is_valid_resident_id("11010519491231002X")
    assert not is_valid_resident_id("110105194912310021")   # wrong check digit
    assert not is_valid_resident_id("110105194913310027")   # impossible date
    assert categories("身份证 11010519491231002X") == [O.RESIDENT_ID_FIELD]
    assert categories("身份证 110105194912310021") == []


def test_labeled_and_freeform_not_double_counted():
    spans = contact_spans("手机：13812345678", include_freeform=True)
    assert len(spans) == 1


def test_freeform_is_opt_in():
    assert contact_spans("我的电话是13812345678") == ()


@pytest.mark.parametrize("text", [
    "OPENAI_API_KEY=sk-proj-" + "A1b2C3d4" * 5,
    "sk-" + "a" * 48,
    "sk-ant-api03-" + "x" * 40,
    "AKIAIOSFODNN7EXAMPLE",
    "AIza" + "B" * 35,
    "xoxb-1234567890-abcdefghij",
])
def test_cloud_keys_detected(text):
    assert cloud_key_spans(text)


@pytest.mark.parametrize("text", ["task-proj-1", "sk-short", "AKIA123", "hello world"])
def test_cloud_keys_negatives(text):
    assert cloud_key_spans(text) == ()


def test_redaction_freeform_and_cloud():
    out, count = scan_redaction("电话13812345678，key sk-proj-" + "Z" * 30)
    assert out == "电话[PHONE REDACTED]，key [API KEY REDACTED]"
    assert count == 2


def test_redaction_still_rejects_clean_text():
    with pytest.raises(ValueError):
        scan_redaction("nothing sensitive here")
