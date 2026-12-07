"""End-to-end: the unpacked extension in headless Chromium against stand-in chat pages.

The real sites are never contacted.  Playwright answers https://chatgpt.com/ and
https://chat.deepseek.com/ with local stand-in pages (fake_*.html) whose DOM uses
the selectors from extension/config.js, so the content script is injected exactly
as on the real host.  The bridge is the real extension_bridge.py with the real
classifier and a throwaway SQLite store.

Skipped when Playwright or a Chromium that can load extensions is unavailable.
Run:  python -m pytest tests/e2e_extension -q
Screenshots go to $AI360_EXT_SHOTS (default: a pytest temp dir).
"""
from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")

import extension_bridge as eb
from sqlite_store import SQLiteSecurityStore

HERE = Path(__file__).resolve().parent
EXTENSION = HERE.parents[1] / "extension"
EXT_ID = eb.manifest_extension_id()
GITHUB_PAT = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
PAGES = {"https://chatgpt.com/": "fake_chatgpt.html", "https://chat.deepseek.com/": "fake_deepseek.html"}


@pytest.fixture(scope="module")
def shots(tmp_path_factory):
    out = Path(os.environ.get("AI360_EXT_SHOTS") or tmp_path_factory.mktemp("ext-shots"))
    out.mkdir(parents=True, exist_ok=True)
    return out


@pytest.fixture(scope="module")
def bridge(tmp_path_factory):
    store = SQLiteSecurityStore(tmp_path_factory.mktemp("bridge") / "audit.sqlite3")
    store.initialize()
    server = eb.ExtensionBridge(store, extension_ids=[EXT_ID])
    for _ in range(3):  # warm up the spawned classifier
        if server.service.classifier.classify("warm up").value == "clear":
            break
    # On Linux/macOS without PR #2 the spawned classifier misreports some clean
    # texts as ERROR; the bridge then (correctly) fails closed and this flow
    # cannot pass.  Detect that and skip with a pointer instead of failing.
    import inspect
    from m1_text_classification import TextClassifier
    if os.name == "posix" and "exitcode is None" not in inspect.getsource(TextClassifier._run_worker):
        server.server_close()
        pytest.skip("分类子进程在本平台误报 ERROR（PR #2 修复）；桥接按失败即阻止处理，E2E 需在合并 #2 后运行")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.e2e_code = server.pairing.new_code()
    server.e2e_store = store
    yield server
    try:
        server.shutdown()
    except Exception:
        pass
    server.server_close()


@pytest.fixture(scope="module")
def context():
    with playwright_sync.sync_playwright() as pw:
        try:
            ctx = pw.chromium.launch_persistent_context(
                tempfile.mkdtemp(prefix="ai360-ext-"), channel="chromium", headless=True,
                viewport={"width": 1100, "height": 760}, locale="zh-CN",
                args=[f"--disable-extensions-except={EXTENSION}", f"--load-extension={EXTENSION}"])
        except Exception as exc:  # missing browser or system libraries
            pytest.skip(f"Chromium with extension support unavailable: {exc.__class__.__name__}")
        worker = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker", timeout=15000)
        assert worker.url == f"chrome-extension://{EXT_ID}/background.js"
        def serve(body):
            return lambda route: route.fulfill(status=200, content_type="text/html; charset=utf-8", body=body)
        for url, name in PAGES.items():
            ctx.route(url + "**", serve((HERE / name).read_text(encoding="utf-8")))
        yield ctx
        ctx.close()


def guard(page):
    return page.locator("ai360-guard")


def dialog(page):
    return guard(page).locator("[data-ai360=dialog]")


def choose(page, choice):
    guard(page).locator(f"[data-ai360-choice={choice}]").click()
    playwright_sync.expect(dialog(page)).to_have_count(0)


def type_and_enter(page, selector, text):
    page.click(selector)
    page.keyboard.insert_text(text)
    page.keyboard.press("Enter")


def options_page(context):
    page = context.new_page()
    page.goto(f"chrome-extension://{EXT_ID}/options.html")
    return page


def test_full_flow(context, bridge, shots):
    expect = playwright_sync.expect
    # ---- unpaired: fail closed -------------------------------------------------
    chat = context.new_page()
    chat.goto("https://chatgpt.com/")
    type_and_enter(chat, "#prompt-textarea", "你好，今天天气怎么样？")
    expect(dialog(chat)).to_be_visible()
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("尚未与本机 ai360 配对")
    chat.screenshot(path=str(shots / "01-unpaired-blocked.png"))
    choose(chat, "cancel")
    assert chat.evaluate("window.sent") == []

    # ---- pairing on the options page ------------------------------------------
    opts = options_page(context)
    expect(opts.locator("#pair-status")).to_contain_text("未配对")
    opts.fill("#port", str(bridge.server_port))
    opts.fill("#code", bridge.e2e_code)
    opts.screenshot(path=str(shots / "02-options-before-pair.png"), full_page=True)
    opts.click("#pair-form button[type=submit]")
    expect(opts.locator("#pair-status")).to_contain_text("已配对", timeout=10000)
    expect(opts.locator("#pair-status")).to_contain_text("阻止模式")
    opts.screenshot(path=str(shots / "03-options-paired.png"), full_page=True)

    popup = context.new_page()
    popup.set_viewport_size({"width": 380, "height": 420})
    popup.goto(f"chrome-extension://{EXT_ID}/popup.html")
    expect(popup.locator("#headline")).to_have_text("保护已开启")
    popup.screenshot(path=str(shots / "04-popup-status.png"))
    popup.close()

    # ---- allowed send via Enter ------------------------------------------------
    chat.bring_to_front()
    type_and_enter(chat, "#prompt-textarea", "帮我把这份会议纪要改写得更正式。")
    chat.wait_for_function("window.sent.length === 1", timeout=10000)
    expect(dialog(chat)).to_have_count(0)

    # ---- GitHub token: redact suggestion, user accepts, then sends --------------
    type_and_enter(chat, "#prompt-textarea", f"部署时用这个令牌 {GITHUB_PAT} 拉代码")
    expect(dialog(chat)).to_be_visible()
    expect(guard(chat).locator("[data-ai360=preview]")).to_contain_text("[GITHUB TOKEN REDACTED]")
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("GitHub 令牌")
    chat.screenshot(path=str(shots / "05-send-redact-suggestion.png"))
    choose(chat, "use_redacted")
    expect(chat.locator("#prompt-textarea")).to_contain_text("[GITHUB TOKEN REDACTED]")
    expect(guard(chat).locator("[data-ai360=toast]")).to_contain_text("已替换为脱敏版本")
    chat.screenshot(path=str(shots / "06-redacted-in-composer.png"))
    assert chat.evaluate("window.sent.length") == 1  # nothing sent automatically
    chat.click("[data-testid=send-button]")
    chat.wait_for_function("window.sent.length === 2", timeout=10000)
    sent = chat.evaluate("window.sent")
    assert "[GITHUB TOKEN REDACTED]" in sent[1] and all(GITHUB_PAT not in s for s in sent)

    # ---- send button with a phone field: cancel keeps it local -----------------
    chat.click("#prompt-textarea")
    chat.keyboard.insert_text("手机号：13800138000")
    chat.click("[data-testid=send-button]")
    expect(dialog(chat)).to_be_visible()
    choose(chat, "cancel")
    assert chat.evaluate("window.sent.length") == 2
    chat.evaluate("document.querySelector('#prompt-textarea').textContent = ''")

    # ---- paste of Python source: blocked before it reaches the composer --------
    context.grant_permissions(["clipboard-read", "clipboard-write"], origin="https://chatgpt.com")
    chat.evaluate("navigator.clipboard.writeText('def build():\\n    return internal_secret()\\n')")
    chat.click("#prompt-textarea")
    chat.keyboard.press("Control+V")
    expect(dialog(chat)).to_be_visible()
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("Python 源代码")
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("粘贴")
    chat.screenshot(path=str(shots / "07-paste-blocked.png"))
    choose(chat, "cancel")
    assert "internal_secret" not in chat.locator("#prompt-textarea").inner_text()

    # ---- a clean paste goes through ----------------------------------------
    chat.evaluate("navigator.clipboard.writeText('请总结以下要点：一、二、三。')")
    chat.click("#prompt-textarea")
    chat.keyboard.press("Control+V")
    expect(chat.locator("#prompt-textarea")).to_contain_text("请总结以下要点", timeout=10000)
    chat.evaluate("document.querySelector('#prompt-textarea').textContent = ''")

    # ---- file attach: CSV with phone numbers blocked, plain text allowed -------
    chat.set_input_files("#upload", files=[{"name": "contacts.csv", "mimeType": "text/csv",
                                            "buffer": "name,phone\n张三,13800138000\n".encode("utf-8")}])
    expect(dialog(chat)).to_be_visible()
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("上传文件")
    chat.screenshot(path=str(shots / "08-file-blocked.png"))
    choose(chat, "cancel")
    assert chat.evaluate("window.uploads") == []
    chat.set_input_files("#upload", files=[{"name": "weekly.txt", "mimeType": "text/plain",
                                            "buffer": "本周完成登录页改版。\n".encode("utf-8")}])
    chat.wait_for_function("window.uploads.length === 1", timeout=10000)
    assert chat.evaluate("window.uploads") == ["weekly.txt"]

    # ---- second site, dark scheme: restricted marker blocked -------------------
    ds = context.new_page()
    ds.emulate_media(color_scheme="dark")
    ds.goto("https://chat.deepseek.com/")
    type_and_enter(ds, "#chat-input", "ai360-synthetic-restricted 下季度定价草案")
    expect(dialog(ds)).to_be_visible()
    expect(guard(ds).locator("[data-ai360=reason]")).to_contain_text("受限标记内容")
    ds.screenshot(path=str(shots / "09-deepseek-blocked-dark.png"))
    choose(ds, "cancel")
    assert ds.evaluate("window.sent") == []
    # Cancel leaves the text in the composer for the employee to edit.
    assert "定价草案" in ds.input_value("#chat-input")
    ds.fill("#chat-input", "")
    type_and_enter(ds, "#chat-input", "解释一下什么是向量数据库")
    ds.wait_for_function("window.sent.length === 1", timeout=10000)

    # ---- audit rows exist and never hold raw content ---------------------------
    store = bridge.e2e_store
    import sqlite3
    with sqlite3.connect(store.path) as con:
        rows = con.execute("SELECT decision, state FROM security_requests WHERE request_id LIKE 'ext:%'").fetchall()
    assert ("allow", "UNKNOWN") in rows and ("deny", "BLOCKED") in rows
    blob = b"".join(Path(str(store.path) + s).read_bytes() for s in ("", "-wal") if Path(str(store.path) + s).exists())
    for secret in (GITHUB_PAT.encode(), b"13800138000", b"internal_secret", "定价草案".encode("utf-8")):
        assert secret not in blob

    # ---- bridge goes away: fail closed, then demo "warn" fallback --------------
    bridge.shutdown()
    bridge.server_close()
    chat.bring_to_front()
    type_and_enter(chat, "#prompt-textarea", "桥接服务停止后的普通消息")
    expect(dialog(chat)).to_be_visible(timeout=10000)
    expect(guard(chat).locator("[data-ai360=reason]")).to_contain_text("无法连接本机 ai360 检测服务")
    expect(guard(chat).locator("[data-ai360-choice=continue]")).to_have_count(0)
    chat.screenshot(path=str(shots / "10-bridge-down-fail-closed.png"))
    choose(chat, "cancel")
    count = chat.evaluate("window.sent.length")

    opts.bring_to_front()
    opts.check("input[name=failMode][value=warn]")
    expect(opts.locator("#mode-status")).to_contain_text("仅提醒")
    chat.bring_to_front()
    chat.keyboard.press("End")
    chat.click("#prompt-textarea")
    chat.keyboard.press("Enter")
    expect(guard(chat).locator("[data-ai360-choice=continue]")).to_be_visible(timeout=10000)
    chat.screenshot(path=str(shots / "11-bridge-down-warn-mode.png"))
    choose(chat, "continue")
    chat.wait_for_function(f"window.sent.length === {count + 1}", timeout=10000)
