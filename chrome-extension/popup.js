"use strict";
const tokEl = document.getElementById("tok");
const stEl = document.getElementById("st");
const shellEl = document.getElementById("hud-shell");
const badgeTextEl = document.getElementById("guard-badge-text");
const originEl = document.getElementById("guard-origin");
const pauseLabelEl = document.getElementById("btn-pause-label");

let isPaused = false;
let currentOrigin = "";

function setGuardVisual(state, originText) {
  if (shellEl) shellEl.setAttribute("data-guard-state", state);
  if (badgeTextEl) {
    const labels = {
      idle: "STANDBY",
      paired: "ACTIVE",
      paused: "PAUSED",
      blocked: "BLOCKED",
    };
    badgeTextEl.textContent = labels[state] || "STANDBY";
  }
  if (originEl) {
    if (originText) {
      originEl.textContent = originText;
    } else if (state === "paused") {
      originEl.textContent = currentOrigin ? `Paused · ${currentOrigin}` : "Guard suspended by operator";
    } else if (state === "paired" && currentOrigin) {
      originEl.textContent = currentOrigin;
    } else {
      originEl.textContent = "No tab paired · local loopback";
    }
  }
  if (pauseLabelEl) {
    pauseLabelEl.textContent = state === "paused" ? "Resume Guard" : "Pause Guard";
  }
}

chrome.storage.local.get(["pairingToken", "paused", "pairedOrigin"]).then((d) => {
  if (d.pairingToken) tokEl.value = d.pairingToken;
  isPaused = Boolean(d.paused);
  currentOrigin = d.pairedOrigin || "";
  if (isPaused) {
    stEl.textContent = "Paused by user.";
    setGuardVisual("paused");
  } else if (currentOrigin) {
    stEl.textContent = `Paired: ${currentOrigin}`;
    setGuardVisual("paired", currentOrigin);
  } else {
    setGuardVisual("idle");
  }
});

document.getElementById("btn-pair").addEventListener("click", async () => {
  const token = tokEl.value.trim();
  if (!token) {
    stEl.textContent = "Enter pairing token first.";
    setGuardVisual("blocked", "Missing pairing token");
    return;
  }
  isPaused = false;
  await chrome.storage.local.set({ pairingToken: token, paused: false });
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) {
    stEl.textContent = "No active tab.";
    setGuardVisual("blocked", "No active browser tab");
    return;
  }
  const origin = new URL(tab.url).origin;
  chrome.runtime.sendMessage({ type: "INTEGRITY_PAIR_TAB", tabId: tab.id, origin, title: tab.title || "" }, (res) => {
    if (res && res.ok) {
      currentOrigin = origin;
      stEl.textContent = `Paired ${origin} → 127.0.0.1:18971`;
      setGuardVisual("paired", origin);
    } else {
      stEl.textContent = `Blocked: ${(res && res.error) || "offline"}`;
      setGuardVisual("blocked", origin);
    }
  });
});

document.getElementById("btn-pause").addEventListener("click", async () => {
  isPaused = !isPaused;
  await chrome.storage.local.set({ paused: isPaused });
  if (isPaused) {
    stEl.textContent = "Companion paused.";
    setGuardVisual("paused");
  } else {
    stEl.textContent = currentOrigin ? `Guard resumed · ${currentOrigin}` : "Guard resumed · ready to pair.";
    setGuardVisual(currentOrigin ? "paired" : "idle", currentOrigin || "No tab paired · local loopback");
  }
});
