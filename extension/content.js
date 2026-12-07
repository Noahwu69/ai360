/*
 * ai360 浏览器扩展原型：内容脚本。
 *
 * 在获准名单内的 AI 网站上，于捕获阶段拦下三类动作，先问本机 ai360，再决定是否放行：
 *   1. 粘贴（文本或文件）；
 *   2. 拖放文件、通过 <input type="file"> 选择文件；
 *   3. 发送（回车、点击发送按钮、表单提交）。
 *
 * 放行时由本脚本在 release() 内同步重新执行原动作（插入文本 / 重新派发事件 / 点击按钮），
 * 期间产生的事件不再被拦截。键盘、点击、粘贴只拦截浏览器标记为 isTrusted 的用户操作；
 * 文件选择与拖放不论来源一律检查。站点选择器见 config.js，可能随改版失效。
 *
 * 界面使用 Shadow DOM，所有文本均通过 textContent 写入，不使用 innerHTML。
 * 内容脚本不持有配对令牌，也不把被检查的内容写入任何存储。
 */
(function () {
  'use strict';
  const CONFIG = globalThis.AI360_CONFIG;
  const V = globalThis.AI360_VERDICT;
  const site = CONFIG && CONFIG.siteForHost(location.hostname);
  if (!site || globalThis.__ai360ExtensionLoaded) return;
  globalThis.__ai360ExtensionLoaded = true;

  const composerSelector = site.composer.join(',');
  const sendSelector = site.send.join(',');
  let busy = false;
  // 放行时同步执行原动作期间为 true：button.click() / requestSubmit() 触发的
  // 后续事件（部分在浏览器看来是“可信”的）不再被拦截，避免死循环。
  let releasing = false;
  function release(action) {
    releasing = true;
    try { action(); } finally { releasing = false; }
  }

  // ---------- 与后台通信 ----------
  async function ask(message) {
    try {
      const reply = await chrome.runtime.sendMessage({ type: 'check', ...message });
      return reply || V.fallback('extension_error', 'enforce', message.kind);
    } catch (_) {
      return V.fallback('extension_error', 'enforce', message.kind);
    }
  }

  // ---------- 输入框工具 ----------
  function composerFrom(node) {
    const el = node && node.nodeType === 1 ? node : node && node.parentElement;
    return el ? el.closest(composerSelector) : null;
  }
  function findComposer() {
    for (const selector of site.composer) {
      const el = document.querySelector(selector);
      if (el) return el;
    }
    return null;
  }
  function composerText(el) {
    if (!el) return '';
    if ('value' in el && typeof el.value === 'string') return el.value;
    return el.innerText || '';
  }
  function insertText(el, text) {
    el.focus();
    // execCommand 会触发站点框架（React / ProseMirror）能识别的 input 事件。
    if (!document.execCommand('insertText', false, text)) {
      if ('value' in el) {
        const start = el.selectionStart ?? el.value.length;
        const end = el.selectionEnd ?? el.value.length;
        el.setRangeText(text, start, end, 'end');
        el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
      } else {
        el.textContent += text;
        el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
      }
    }
  }
  function replaceComposer(el, text) {
    el.focus();
    if ('value' in el && typeof el.value === 'string') el.select();
    else {
      const range = document.createRange();
      range.selectNodeContents(el);
      const sel = getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    insertText(el, text);
  }

  // ---------- 界面（Shadow DOM） ----------
  const STYLE = `
    :host { all: initial; }
    .layer { position: fixed; inset: 0; z-index: 2147483647; display: flex; align-items: center; justify-content: center;
      background: rgba(15, 23, 42, .45); font: 15px/1.6 system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; }
    .box { background: #fff; color: #1e293b; width: min(520px, calc(100vw - 32px)); border-radius: 12px;
      box-shadow: 0 20px 50px rgba(0,0,0,.25); padding: 20px 22px; border-top: 5px solid #b45309; }
    .box.block { border-top-color: #b91c1c; }
    .tag { display: inline-block; font-size: 12px; font-weight: 600; letter-spacing: .02em; color: #475569; }
    h2 { margin: 4px 0 8px; font-size: 18px; }
    p { margin: 0 0 10px; }
    pre { max-height: 180px; overflow: auto; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px;
      white-space: pre-wrap; word-break: break-all; font: 13px/1.5 ui-monospace, Consolas, monospace; margin: 0 0 12px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
    button { font: inherit; border-radius: 8px; padding: 6px 14px; border: 1px solid #94a3b8; background: #fff; color: #1e293b; cursor: pointer; }
    button.primary { background: #1d4ed8; border-color: #1d4ed8; color: #fff; }
    button.risky { border-color: #b91c1c; color: #b91c1c; }
    button:focus-visible { outline: 3px solid #f59e0b; outline-offset: 2px; }
    .note { font-size: 12px; color: #64748b; margin-top: 10px; }
    .toast { position: fixed; right: 16px; bottom: 16px; z-index: 2147483647; max-width: min(420px, calc(100vw - 32px));
      background: #1e293b; color: #f8fafc; padding: 10px 14px; border-radius: 10px; font: 14px/1.5 system-ui, "PingFang SC", "Microsoft YaHei", sans-serif;
      box-shadow: 0 10px 30px rgba(0,0,0,.3); border-left: 4px solid #f59e0b; }
    @media (prefers-color-scheme: dark) {
      .box { background: #0f172a; color: #e2e8f0; } pre { background: #1e293b; border-color: #334155; color: #e2e8f0; }
      button { background: #1e293b; color: #e2e8f0; border-color: #475569; } .tag, .note { color: #94a3b8; }
    }`;
  let host = null;
  function shadow() {
    if (!host || !host.isConnected) {
      host = document.createElement('ai360-guard');
      host.attachShadow({ mode: 'open' });
      const style = document.createElement('style');
      style.textContent = STYLE;
      host.shadowRoot.append(style);
      (document.body || document.documentElement).append(host);
    }
    return host.shadowRoot;
  }
  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (key === 'text') node.textContent = value;
      else node.setAttribute(key, value);
    }
    node.append(...children);
    return node;
  }

  function toast(message) {
    const root = shadow();
    root.querySelectorAll('.toast').forEach((n) => n.remove());
    const node = el('div', { class: 'toast', role: 'status', 'data-ai360': 'toast', text: message });
    root.append(node);
    setTimeout(() => node.remove(), 7000);
  }

  const LABELS = {
    use_redacted: ['使用脱敏版本', 'primary'],
    cancel: ['取消', ''],
    continue: ['仍然继续（演示模式）', 'risky'],
  };
  const TITLES = { paste: '粘贴已暂停', send: '发送已暂停', file: '上传已暂停' };

  /** 显示处置对话框，返回用户选择的按钮 id。 */
  function dialog(result, kind) {
    return new Promise((resolve) => {
      const root = shadow();
      root.querySelectorAll('.toast').forEach((n) => n.remove());
      const options = V.choices(result, kind);
      const previous = document.activeElement;
      const close = (choice) => {
        layer.remove();
        if (previous && previous.focus) previous.focus();
        resolve(choice);
      };
      const buttons = options.map((id) => {
        let [label, cls] = LABELS[id];
        if (id === 'cancel' && options.length === 1) label = '知道了';
        const button = el('button', { type: 'button', class: cls, 'data-ai360-choice': id, text: label });
        button.addEventListener('click', () => close(id));
        return button;
      });
      const children = [
        el('span', { class: 'tag', text: `ai360 外发检查 · ${site.name}` }),
        el('h2', { id: 'ai360-title', text: TITLES[kind] || '操作已暂停' }),
        el('p', { id: 'ai360-reason', 'data-ai360': 'reason', text: result.reason }),
      ];
      if (result.verdict === 'redact' && kind !== 'file') {
        children.push(el('p', { text: '脱敏版本预览：' }), el('pre', { 'data-ai360': 'preview', text: result.redacted }));
      }
      children.push(el('div', { class: 'row' }, buttons));
      const audited = typeof result.request_id === 'string';
      const note = result.mode === 'warn'
        ? `演示模式：允许继续。${audited ? '本次检查结果已写入本机审计。' : '本机服务不可用，本次未写入审计。'}正式部署请使用阻止模式。`
        : '检查只在本机进行，内容不会上传到 ai360 以外的地方。原文与命中的内容不会被保存。';
      children.push(el('p', { class: 'note', text: note }));
      const box = el('div', {
        class: `box ${result.verdict === 'block' ? 'block' : 'redact'}`, role: 'alertdialog', 'aria-modal': 'true',
        'aria-labelledby': 'ai360-title', 'aria-describedby': 'ai360-reason', 'data-ai360': 'dialog',
      }, children);
      const layer = el('div', { class: 'layer' }, [box]);
      layer.addEventListener('keydown', (event) => {
        event.stopPropagation();
        if (event.key === 'Escape') close('cancel');
        if (event.key === 'Tab') {
          const i = buttons.indexOf(root.activeElement);
          const next = buttons[(i + (event.shiftKey ? -1 : 1) + buttons.length) % buttons.length];
          event.preventDefault();
          next.focus();
        }
      });
      root.append(layer);
      buttons[0].focus();
    });
  }

  /** 统一处置：返回 {go: boolean, text?: string}。 */
  async function decide(kind, message) {
    let result = await ask({ kind, ...message });
    if (result.verdict === 'allow') return { go: true };
    if (kind === 'file' && message.filename) result = { ...result, reason: `「${message.filename}」${result.reason}` };
    const choice = await dialog(result, kind);
    if (choice === 'use_redacted') return { go: true, text: result.redacted, redacted: true };
    if (choice === 'continue' && result.mode === 'warn') return { go: true };
    return { go: false };
  }

  // ---------- 文件 ----------
  function toBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(binary);
  }
  async function checkFiles(files) {
    for (const file of files) {
      const message = { filename: file.name.slice(0, 128) || 'unnamed', size: file.size, content_b64: '' };
      if (file.size <= CONFIG.MAX_FILE) message.content_b64 = toBase64(await file.arrayBuffer());
      const outcome = await decide('file', message);
      if (!outcome.go) return false;
    }
    return true;
  }
  function transferOf(files) {
    const dt = new DataTransfer();
    for (const file of files) dt.items.add(file);
    return dt;
  }

  // ---------- 发送 ----------
  function sendButton() {
    for (const selector of site.send) {
      const button = document.querySelector(selector);
      if (button && !button.disabled && button.getAttribute('aria-disabled') !== 'true') return button;
    }
    return null;
  }
  async function gateSend(composer, proceed) {
    const text = composerText(composer);
    if (!text.trim()) { release(proceed); return; }
    if (busy) return;
    busy = true;
    try {
      const outcome = await decide('send', { text });
      if (!outcome.go) return;
      if (outcome.redacted) {
        // 不自动发送脱敏版本：让员工先看一眼再决定。
        replaceComposer(composer, outcome.text);
        toast('已替换为脱敏版本，请确认内容后再次发送。');
        return;
      }
      release(proceed);
    } finally {
      busy = false;
    }
  }

  // ---------- 事件拦截（捕获阶段，先于站点自身的处理） ----------
  window.addEventListener('paste', async (event) => {
    if (!event.isTrusted) return;
    const composer = composerFrom(event.target);
    if (!composer || !event.clipboardData) return;
    const files = Array.from(event.clipboardData.files || []);
    const text = event.clipboardData.getData('text/plain') || '';
    if (!files.length && !text) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (busy) return;
    busy = true;
    try {
      if (files.length) {
        if (!(await checkFiles(files))) return;
        composer.focus();
        release(() => composer.dispatchEvent(new ClipboardEvent('paste', { clipboardData: transferOf(files), bubbles: true, cancelable: true })));
        return;
      }
      const outcome = await decide('paste', { text });
      if (!outcome.go) return;
      insertText(composer, outcome.text ?? text);
      if (outcome.redacted) toast('已粘贴脱敏版本。');
    } finally {
      busy = false;
    }
  }, true);

  window.addEventListener('drop', async (event) => {
    // 文件类事件不看 isTrusted：只放过本脚本自己在 release() 中重新派发的那一次。
    if (releasing || !event.dataTransfer) return;
    const files = Array.from(event.dataTransfer.files || []);
    if (!files.length) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (busy) return;
    busy = true;
    try {
      if (!(await checkFiles(files))) return;
      const target = event.target && event.target.isConnected ? event.target : document.body;
      release(() => target.dispatchEvent(new DragEvent('drop', {
        dataTransfer: transferOf(files), bubbles: true, cancelable: true, clientX: event.clientX, clientY: event.clientY,
      })));
    } finally {
      busy = false;
    }
  }, true);

  // 文件选择框：先吞掉原生的 input/change，检查通过后再重新派发。
  window.addEventListener('input', (event) => {
    const t = event.target;
    if (!releasing && t instanceof HTMLInputElement && t.type === 'file') event.stopImmediatePropagation();
  }, true);
  window.addEventListener('change', async (event) => {
    const input = event.target;
    if (releasing || !(input instanceof HTMLInputElement) || input.type !== 'file') return;
    const files = Array.from(input.files || []);
    if (!files.length) return;
    event.stopImmediatePropagation();
    const ok = await checkFiles(files);
    if (!ok) {
      input.value = '';
      return;
    }
    release(() => {
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    });
  }, true);

  window.addEventListener('keydown', (event) => {
    if (releasing || !event.isTrusted || event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    const composer = composerFrom(event.target);
    if (!composer) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    gateSend(composer, () => {
      const button = sendButton();
      if (button) { button.click(); return; }
      const form = composer.closest('form');
      if (form && form.requestSubmit) { form.requestSubmit(); return; }
      composer.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true }));
    });
  }, true);

  window.addEventListener('click', (event) => {
    if (releasing || !event.isTrusted || !(event.target instanceof Element)) return;
    const button = event.target.closest(sendSelector);
    if (!button) return;
    const composer = findComposer();
    if (!composer || !composerText(composer).trim()) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    gateSend(composer, () => button.click());
  }, true);

  window.addEventListener('submit', (event) => {
    if (releasing || !event.isTrusted || !(event.target instanceof HTMLFormElement)) return;
    const composer = event.target.querySelector(composerSelector);
    if (!composer || !composerText(composer).trim()) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const form = event.target;
    gateSend(composer, () => form.requestSubmit());
  }, true);
})();
