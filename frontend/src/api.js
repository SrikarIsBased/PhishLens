async function handle(res) {
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try { const j = await res.json(); msg = j.detail?.[0]?.msg || j.detail || msg } catch { /* ignore */ }
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  return res.json()
}

const json = (path, body, method = 'POST') =>
  fetch(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(handle)

// accounts (session is an HttpOnly cookie set by the API; JS never sees the token)
export const register = (email, password) => json('/api/auth/register', { email, password })
export const login = (email, password) => json('/api/auth/login', { email, password })
export const logout = () => json('/api/auth/logout', {})
export const getMe = () => fetch('/api/me').then(r => (r.status === 401 ? null : handle(r)))
export const updateMe = (patch) => json('/api/me', patch, 'PATCH')
export const getServerHistory = () => fetch('/api/me/history').then(handle)
export const clearServerHistory = () => fetch('/api/me/history', { method: 'DELETE' }).then(handle)
export const getScan = (id) => fetch(`/api/scans/${encodeURIComponent(id)}`).then(handle)
export const deleteAccount = (password) => json('/api/me', { password }, 'DELETE')

export const scanUrl = (url) => json('/api/scan/url', { url })
export const scanMessage = (text) => json('/api/scan/message', { text })
export const scanQr = (file) => {
  const fd = new FormData()
  fd.append('file', file)
  return fetch('/api/scan/qr', { method: 'POST', body: fd }).then(handle)
}
export const scanEmail = (file) => {
  const fd = new FormData()
  fd.append('file', file)
  return fetch('/api/scan/email', { method: 'POST', body: fd }).then(handle)
}
export const getModel = () => fetch('/api/model').then(handle)
export const getHealth = () => fetch('/api/health').then(handle)

// admin (server checks the role; these 403 for everyone else)
export const getAdminOverview = (days) => fetch(`/api/admin/overview?days=${days}`).then(handle)
export const getAdminScans = (limit = 50) => fetch(`/api/admin/scans?limit=${limit}`).then(handle)
