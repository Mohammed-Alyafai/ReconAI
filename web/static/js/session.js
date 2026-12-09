/** One same-origin API transport for session expiry and CSRF handling. */
export async function apiFetch(input, options = {}) {
    const headers = new Headers(options.headers || {});
    const method = (options.method || 'GET').toUpperCase();
    const url = new URL(input, location.href);
    if (url.origin !== location.origin) throw new Error('API requests must use the workspace origin.');
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
        headers.set('X-CSRF-Token', document.querySelector('meta[name="csrf-token"]')?.content || '');
    }
    const response = await window.fetch(input, { ...options, headers, credentials: 'same-origin' });
    if (response.status === 401) {
        location.assign('/login');
        throw new Error('Your session expired. Sign in again.');
    }
    return response;
}
