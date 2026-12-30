// public/api.js — shared API helper for Sovabia portals
window.API = {
  base: '/api',
  token: localStorage.getItem('sovabia_token') || null,

  setToken(t) {
    this.token = t;
    if (t) localStorage.setItem('sovabia_token', t);
    else localStorage.removeItem('sovabia_token');
  },

  clearToken() {
    this.token = null;
    localStorage.removeItem('sovabia_token');
  },

  async req(method, url, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;

    const res = await fetch(this.base + url, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined
    });

    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }

    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  },

  get(url)        { return this.req('GET', url); },
  post(url, body) { return this.req('POST', url, body); }
};