"""Unit tests for the canonical resource grammar (reject, don't repair)."""
import pytest

from resource_canonical import (ResourceNotCanonical, canonical_resource,
                                check_resource_text, is_canonical_resource)


@pytest.mark.parametrize("value", [
    "demo_files/guide.txt", "knowledge/general", "target-a", "synthetic-receiver",
    "知识库/通用说明.txt", "reports/2026 Q4/summary.pdf", "a.b.c/d-e_f~g/h#1",
    "https://example.com/", "http://127.0.0.1:8080/receive",
    "https://docs.example.com:8443/a%20b/c?q=1&r=%2F", "https://example.com/dir/",
    "https://example.com/a?next=/b?c", "bob.smith+tag@example.com", "O'Neil@mail.example.org",
])
def test_canonical_values_are_fixed_points(value):
    assert canonical_resource(value) == value
    assert is_canonical_resource(value)


@pytest.mark.parametrize("value, canonical", [
    ("HTTPS://Example.COM/a", "https://example.com/a"),
    ("https://example.com:443/a", "https://example.com/a"),
    ("http://example.com:80", "http://example.com/"),
    ("https://example.com", "https://example.com/"),
    ("https://example.com/%7euser", "https://example.com/~user"),
    ("https://example.com/a%2fb?x", None),            # encoded separator: refused
    ("https://example.com/?q=%2f", "https://example.com/?q=%2F"),
    ("Bob@Example.COM", "Bob@example.com"),
])
def test_url_and_recipient_variants_are_not_accepted_as_is(value, canonical):
    if canonical is None:
        with pytest.raises(ResourceNotCanonical):
            canonical_resource(value)
    else:
        assert canonical_resource(value) == canonical
    # Only the canonical spelling itself is ever authorisable.
    assert not is_canonical_resource(value)


@pytest.mark.parametrize("value", [
    # paths
    "a/../b", "../a", "a/./b", "./a", "a//b", "a/", "/a", "//server/share", "a\\b",
    "C:/x", "c:x", "a/b.", "a/b ", "a/ b", "a/b:stream", "a/%2e%2e/b", "a/%41", "~/x", "~user/x",
    "NUL", "a/con", "a/Com1.txt", "a/lpt9", "a/b?c", "a/b*", "a/<b>", 'a/"b"', "a|b",
    # character level
    "", " ", "a\x00", "a\tb", "a\nb", "a\u0085b", "a\u2028b", "a\u00a0b", "a\u3000b",
    "a\u200bb", "a\u200db", "a\ufeffb", "a\u202eb", "a\u2066b", "\ud800", "a\ue000",
    "\uff41", "\ufb01le", "e\u0301", "x" * 513,
    # urls
    "file:///etc/passwd", "ftp://example.com/", "javascript:alert(1)", "mailto:a@b.co",
    "https://user:pw@example.com/", "https://example.com@evil.com/", "https://[::1]/",
    "https://example.com./", "https://exa_mple.com/", "https://例え.jp/", "https://xn--/",
    "https://2130706433/", "https://0x7f.0.0.1/", "https://0177.0.0.1/", "https://127.1/",
    "https://256.0.0.1/", "https://example.com:0/", "https://example.com:065/",
    "https://example.com:99999/", "https://example.com:/", "https://example.com/a//b",
    "https://example.com/./a", "https://example.com/a/../b", "https://example.com/a%2Fb",
    "https://example.com/a%5Cb", "https://example.com/a%00", "https://example.com/a%zz",
    "https://example.com/a%", "https://example.com/a b", "https://example.com/a\\b",
    "https://example.com/#frag", "https://example.com/?", "https://example.com/<x>",
    "https:/example.com/", "https://", "https://:80/",
    # recipients
    "a@b", "a@@b.com", "@example.com", "a@", ".a@example.com", "a.@example.com",
    "a..b@example.com", '"a"@example.com', "a@example..com", "a@-example.com",
    "a@example.com.", "a@1.2.3.4", "ü@example.com", "a@ex ample.com", "a b@example.com",
])
def test_non_canonical_values_are_refused(value):
    assert not is_canonical_resource(value)


class _Sneaky(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


def test_str_subclass_is_refused():
    with pytest.raises(ResourceNotCanonical):
        check_resource_text(_Sneaky("demo_files/guide.txt"))
    assert not is_canonical_resource(_Sneaky("demo_files/guide.txt"))


@pytest.mark.parametrize("value", [None, 1, b"demo_files/guide.txt", ["a"]])
def test_non_str_is_refused(value):
    assert not is_canonical_resource(value)
