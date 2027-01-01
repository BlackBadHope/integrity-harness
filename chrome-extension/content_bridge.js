/* content_bridge.js — Visible Shadow-DOM HITL Pill for Integrity MCP Companion.
 * - Always visible when active (zero stealth automation).
 * - Refuses ANY action unless triggered by an explicit physical user click (ev.isTrusted === true).
 * - Never touches browser cookies or page localStorage.
 */
(() => {
  "use strict";

  const host = document.createElement("div");
  host.id = "integrity-mcp-companion-host";
  const shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    .pill { position: fixed; bottom: 14px; right: 14px; z-index: 2147483647; background: #0f172a; color: #e2e8f0;
      border: 1px solid #38bdf8; border-radius: 10px; padding: 8px 12px; font: 12px/1.35 system-ui, sans-serif;
      box-shadow: 0 8px 24px rgba(0,0,0,.45); max-width: 320px; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .btn { background: #0284c7; color: #fff; border: none; border-radius: 6px; padding: 4px 8px; font-weight: 700; cursor: pointer; }
    .btn.pause { background: #475569; }
    .job { margin-top: 8px; padding-top: 8px; border-top: 1px solid #334155; }
    textarea { width: 100%; min-height: 54px; background: #020617; color: #f8fafc; border: 1px solid #334155; border-radius: 6px; margin: 5px 0; }
  `;

  const wrap = document.createElement("div");
  wrap.className = "pill";
  wrap.innerHTML = `<div class="row"><strong>⚡ Integrity MCP (HITL)</strong><button type="button" class="btn pause" id="btn-hide">Pause</button></div><div id="job-area"></div>`;
  shadow.append(style, wrap);

  let currentJob = null;

  function ensureMounted() {
    if (!document.body.contains(host)) document.body.appendChild(host);
  }

  shadow.getElementById("btn-hide").addEventListener("click", (ev) => {
    if (!ev.isTrusted) return;
    chrome.storage.local.set({ paused: true });
    host.remove();
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg || msg.type !== "INTEGRITY_HITL_JOB" || !msg.job) return;
    currentJob = msg.job;
    ensureMounted();
    const area = shadow.getElementById("job-area");
    area.innerHTML = "";
    const box = document.createElement("div");
    box.className = "job";
    const info = document.createElement("div");
    info.textContent = `Job ${currentJob.job_id} (sha256: ${String(currentJob.prompt_sha256 || "").slice(0, 12)})`;
    const btnCopy = document.createElement("button");
    btnCopy.type = "button";
    btnCopy.className = "btn";
    btnCopy.textContent = "1. Copy Prompt";
    btnCopy.addEventListener("click", (ev) => {
      if (!ev.isTrusted) return;
      navigator.clipboard.writeText(String(currentJob.prompt || ""));
    });
    const outArea = document.createElement("textarea");
    outArea.placeholder = "Paste model reply here, then click Approve & Send to local MCP...";
    const btnSend = document.createElement("button");
    btnSend.type = "button";
    btnSend.className = "btn";
    btnSend.textContent = "2. Approve & Return to Local MCP";
    btnSend.addEventListener("click", (ev) => {
      if (!ev.isTrusted || !currentJob) return;
      chrome.runtime.sendMessage(
        {
          type: "INTEGRITY_SUBMIT_HITL_RESULT",
          job_id: currentJob.job_id,
          prompt_sha256: currentJob.prompt_sha256,
          raw_output: outArea.value,
          user_clicked_trusted: true,
        },
        () => {
          area.textContent = "✅ Returned safely (taint-fenced) to 127.0.0.1:18971";
          currentJob = null;
        }
      );
    });
    box.append(info, btnCopy, outArea, btnSend);
    area.appendChild(box);
  });
})();
