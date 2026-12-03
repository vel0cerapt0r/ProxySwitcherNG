const API = "http://127.0.0.1:17892/v1/status";
const ALARM = "proxy-switcher-sync";
function makeProxy(port) {
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: { scheme: "http", host: "127.0.0.1", port: Number(port || 17890) },
      bypassList: ["<local>"]
    }
  };
}

function setProxy(value) {
  return new Promise((resolve) => {
    chrome.proxy.settings.set({ value, scope: "regular" }, () => {
      const error = chrome.runtime.lastError;
      resolve({ ok: !error, error: error ? error.message : "" });
    });
  });
}

function clearProxy() {
  return new Promise((resolve) => {
    chrome.proxy.settings.clear({ scope: "regular" }, () => {
      const error = chrome.runtime.lastError;
      resolve({ ok: !error, error: error ? error.message : "" });
    });
  });
}

function getControl() {
  return new Promise((resolve) => {
    chrome.proxy.settings.get({ incognito: false }, (details) => {
      resolve(details || {});
    });
  });
}

async function saveStatus(status) {
  try { await chrome.storage.local.set({ bridgeStatus: status }); } catch (_) {}
}

async function syncProxy() {
  let state;
  try {
    const response = await fetch(API, { cache: "no-store" });
    if (!response.ok) throw new Error("Приложение ответило HTTP " + response.status);
    state = await response.json();
  } catch (error) {
    const cleared = await clearProxy();
    await saveStatus({
      state: "offline",
      message: "ProxySwitcherNG недоступен; настройки расширения освобождены.",
      detail: String(error),
      cleared: cleared.ok
    });
    return;
  }

  if (!state.enabled || !state.gateway_running) {
    const cleared = await clearProxy();
    await saveStatus({
      state: "disabled",
      message: "Интеграция выключена в ProxySwitcherNG.",
      cleared: cleared.ok,
      detail: cleared.error
    });
    return;
  }

  const before = await getControl();
  if (before.levelOfControl === "controlled_by_other_extensions") {
    await saveStatus({
      state: "conflict",
      message: "Другое расширение установлено позже и управляет прокси. Переустановите Browser Bridge последним.",
      levelOfControl: before.levelOfControl
    });
    return;
  }

  const result = await setProxy(makeProxy(state.proxy_port));
  const after = await getControl();
  await saveStatus({
    state: result.ok && after.levelOfControl === "controlled_by_this_extension" ? "connected" : "error",
    message: result.ok
      ? (after.levelOfControl === "controlled_by_this_extension"
          ? "Браузер подключён к локальному шлюзу."
          : "Браузер не передал расширению управление прокси.")
      : "Не удалось изменить прокси браузера.",
    levelOfControl: after.levelOfControl || before.levelOfControl,
    detail: result.error
  });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: 0.5 });
  syncProxy();
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: 0.5 });
  syncProxy();
});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM) syncProxy();
});
chrome.action.onClicked.addListener(syncProxy);

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === "sync") {
    syncProxy().then(() => sendResponse({ ok: true })).catch((error) => {
      sendResponse({ ok: false, error: String(error) });
    });
    return true;
  }
});
