/*
 * ai360 浏览器扩展原型：站点与选择器配置（唯一需要随网站改版而修改的文件）。
 *
 * 重要：下列选择器是 2026-12 根据公开页面结构整理的“尽力而为”值，
 * 未在登录后的真实站点上逐一验证。AI 网站频繁改版，选择器随时可能失效。
 * 失效时的表现：
 *   - composer 找不到：该站点的粘贴 / 回车拦截不生效（拖放与文件选择仍按事件拦截）；
 *   - send 找不到：点击发送按钮不被拦截，但回车发送仍会被拦截。
 * 因此本原型只能作为演示，不能作为可依赖的管控手段，详见 docs/browser-extension.md。
 *
 * 字段说明：
 *   id        与 extension_bridge.py 的 SITES 一致，写入审计记录；
 *   hosts     精确匹配的主机名（同时需要在 manifest.json content_scripts.matches 中出现）；
 *   composer  输入框（textarea 或 contenteditable）的 CSS 选择器，按顺序尝试；
 *   send      发送按钮的 CSS 选择器；
 */
(function (root) {
  'use strict';
  const SITES = [
    {
      id: 'chatgpt', name: 'ChatGPT', hosts: ['chatgpt.com', 'chat.openai.com'],
      composer: ['#prompt-textarea', 'div.ProseMirror[contenteditable="true"]', 'form textarea'],
      send: ['button[data-testid="send-button"]', 'button#composer-submit-button'],
    },
    {
      id: 'deepseek', name: 'DeepSeek', hosts: ['chat.deepseek.com'],
      composer: ['textarea#chat-input', 'textarea'],
      send: ['div[role="button"][aria-label="发送"]', 'button[aria-label="发送"]', 'button[type="submit"]'],
    },
    {
      id: 'kimi', name: 'Kimi', hosts: ['kimi.moonshot.cn', 'www.kimi.com'],
      composer: ['.chat-input-editor[contenteditable="true"]', 'div[contenteditable="true"]', 'textarea'],
      send: ['.send-button', '[data-testid="msh-chatinput-send-button"]'],
    },
    {
      id: 'tongyi', name: '通义', hosts: ['tongyi.aliyun.com', 'www.tongyi.com'],
      composer: ['textarea'],
      send: ['[class*="operateBtn"]', 'button[type="submit"]'],
    },
    {
      id: 'doubao', name: '豆包', hosts: ['www.doubao.com'],
      composer: ['textarea[data-testid="chat_input_input"]', 'textarea'],
      send: ['#flow-end-msg-send', 'button[data-testid="chat_input_send_button"]'],
    },
    {
      id: 'yiyan', name: '文心一言', hosts: ['yiyan.baidu.com'],
      composer: ['div[contenteditable="true"]', 'textarea'],
      send: ['#sendBtn', '[class*="send-btn"]'],
    },
  ];

  const CONFIG = Object.freeze({
    DEFAULT_PORT: 47360,
    MAX_TEXT: 2048,
    MAX_FILE: 8192,
    REQUEST_TIMEOUT_MS: 4000,
    SITES: Object.freeze(SITES.map(Object.freeze)),
    siteForHost(host) {
      return SITES.find((site) => site.hosts.includes(host)) || null;
    },
  });
  root.AI360_CONFIG = CONFIG;
})(typeof self !== 'undefined' ? self : globalThis);
