async function handle(res) {
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try { const j = await res.json(); msg = j.detail?.[0]?.msg || j.detail || msg } catch { /* ignore */ }
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  return res.json()
}

const json = (path, body) =>
  fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(handle)

export const scanUrl = (url) => json('/api/scan/url', { url })
export const scanMessage = (text) => json('/api/scan/message', { text })
export const scanQr = (file) => {
  const fd = new FormData()
  fd.append('file', file)
  return fetch('/api/scan/qr', { method: 'POST', body: fd }).then(handle)
}
export const getModel = () => fetch('/api/model').then(handle)
export const getHealth = () => fetch('/api/health').then(handle)
