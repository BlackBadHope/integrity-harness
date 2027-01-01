/* background.js — Least-Privilege MV3 Service Worker for Integrity MCP Companion.
 * - Pairing token lives ONLY in chrome.storage.local (never page localStorage).
 * - Connects strictly to http://127.0.0.1:18971 (loopback-only).
 * - Uses chrome.alarms (1m) to cleanly recover after MV3 30s idle sleep.
 */
"use strict";

const MCP_BASE = "http://127.0.0.1:18971";
const ALLOWED_ORIGINS = new Set([
  "https://gemini.google.com",
  "https://claude.ai",
  "https://chatgpt.com",
]);

chrome.alarms.create("integrity_companion_poll", { periodInMinutes: 1 });

async function getConfig() {
  const data = await chrome.storage.local.get(["pairingToken", "paused", "pairedOrigin"]);
  return {
    pairingToken: String(data.pairingToken || "").trim(),
    paused: Boolean(data.paused),
    pairedOrigin: String(data.pairedOrigin || ""),
  };
}

async function pollLocalMcp() {
  const cfg = await getConfig();
  if (!cfg.pairingToken || cfg.paused || !ALLOWED_ORIGINS.has(cfg.pairedOrigin)) return;
  try {
    const resp = await fetch(`${MCP_BASE}/companion/poll?origin=${encodeURIComponent(cfg.pairedOrigin)}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${cfg.pairingToken}` },
    });
    if (!resp.ok) return;
    const payload = await resp.json();
    const jobs = Array.isArray(payload.jobs) ? payload.jobs : [];
    if (!jobs.length) return;
    const tabs = await chrome.tabs.query({ url: `${cfg.pairedOrigin}/*` });
    if (tabs[0] && tabs[0].id !== undefined) {
      chrome.tabs.sendMessage(tabs[0].id, { type: "INTEGRITY_HITL_JOB", job: jobs[0] });
    }
  } catch (_) {
    // Local MCP offline — fail quiet without retry storm
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "integrity_companion_poll") pollLocalMcp();
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return false;

  if (msg.type === "INTEGRITY_PAIR_TAB") {
    (async () => {
      const cfg = await getConfig();
      const origin = String(msg.origin || "");
      if (!cfg.pairingToken || !ALLOWED_ORIGINS.has(origin)) {
        sendResponse({ ok: false, error: "INVALID_PAIR_CONFIG" });
        return;
      }
      const resp = await fetch(`${MCP_BASE}/companion/register`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cfg.pairingToken}`,
        },
        body: JSON.stringify({ tab_id: String(msg.tabId || "active"), origin, title: String(msg.title || "") }),
      });
      const data = await resp.json().catch(() => ({ ok: false }));
      if (data.ok) await chrome.storage.local.set({ pairedOrigin: origin, paused: false });
      sendResponse(data);
    })();
    return true;
  }

  if (msg.type === "INTEGRITY_SUBMIT_HITL_RESULT") {
    // Only accept from a verified allowlisted tab content script
    const tabOrigin = sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : "";
    if (!ALLOWED_ORIGINS.has(tabOrigin)) {
      sendResponse({ ok: false, error: "UNTRUSTED_SENDER" });
      return false;
    }
    (async () => {
      const cfg = await getConfig();
      const resp = await fetch(`${MCP_BASE}/companion/result`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cfg.pairingToken}`,
        },
        body: JSON.stringify({
          job_id: msg.job_id,
          prompt_sha256: msg.prompt_sha256,
          raw_output: String(msg.raw_output || ""),
          user_clicked_trusted: Boolean(msg.user_clicked_trusted),
        }),
      });
      sendResponse(await resp.json().catch(() => ({ ok: false })));
    })();
    return true;
  }

  return false;
});
