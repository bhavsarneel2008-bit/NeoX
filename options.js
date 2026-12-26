const SETTINGS = ["localUrlAnalysis", "downloadAlerts", "pageScanEnabled", "navigationProtection"];
const status = document.getElementById("status");

async function send(type, payload = {}) {
  return chrome.runtime.sendMessage({ type, ...payload });
}

function setStatus(message, isError = false) {
  status.textContent = message;
  status.classList.toggle("error", isError);
}

async function load() {
  const response = await send("NEOX_GET_STATE");
  if (!response?.ok) throw new Error(response?.error || "Could not load NeoX settings.");
  const settings = response.settings || {};
  for (const key of SETTINGS) {
    document.getElementById(key).checked = settings[key] !== false;
  }
  setStatus("Settings loaded. Changes are saved automatically.");
}

for (const key of SETTINGS) {
  document.getElementById(key).addEventListener("change", async (event) => {
    const response = await send("NEOX_UPDATE_SETTINGS", { settings: { [key]: event.target.checked } });
    if (!response?.ok) {
      event.target.checked = !event.target.checked;
      setStatus(response?.error || "Could not save this setting.", true);
      return;
    }
    setStatus("Saved.");
  });
}

load().catch((error) => setStatus(error.message, true));
