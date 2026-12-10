const DEFAULTS = { api: 'http://127.0.0.1:8000', warnAt: 'High Risk' }

chrome.storage.sync.get(DEFAULTS).then((v) => {
  document.getElementById('api').value = v.api
  document.getElementById('warnAt').value = v.warnAt
})

document.getElementById('save').onclick = async () => {
  const api = document.getElementById('api').value.trim() || DEFAULTS.api
  const warnAt = document.getElementById('warnAt').value
  await chrome.storage.sync.set({ api, warnAt })
  document.getElementById('status').textContent = 'Saved.'
}
