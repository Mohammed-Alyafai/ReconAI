/* One icon vocabulary for the map key, canvas nodes and WebGL sprites. */
export const NODE_ROLES = {
    TARGET: { label: 'Target', path: 'M12 2v4 M12 18v4 M2 12h4 M18 12h4 M19 12a7 7 0 1 1-14 0 7 7 0 0 1 14 0 M14 12a2 2 0 1 1-4 0 2 2 0 0 1 4 0' },
    DOMAIN: { label: 'Domain', path: 'M3 4h18v16H3Z M3 9h18 M7 6h.1 M12 12v5 M8 12h8' },
    SUBDOMAIN: { label: 'Subdomain', path: 'M3 3h8v6H3Z M13 15h8v6h-8Z M7 9v9h6' },
    IP_ADDRESS: { label: 'IP address', path: 'M4 4h16v16H4Z M7 9h2 M11 9h2 M15 9h2 M7 15h2 M11 15h2 M15 15h2' },
    PORT: { label: 'Port', path: 'M7 3v7 M17 3v7 M5 10h14v4l-7 5-7-5Z M12 19v3' },
    SERVICE: { label: 'Service', path: 'M3 4h18v16H3Z M6 8l4 4-4 4 M12 16h6' },
    TECHNOLOGY: { label: 'Technology', path: 'M7 7h10v10H7Z M3 9h4 M3 15h4 M17 9h4 M17 15h4 M9 3v4 M15 3v4 M9 17v4 M15 17v4' },
    VULNERABILITY: { label: 'Vulnerability', path: 'M12 3L2 21h20Z M12 9v6 M12 18h.1' },
    SECURITY_FINDING: { label: 'Security finding', path: 'M5 2h10l4 4v16H5Z M15 2v5h4 M9 11h6 M9 15h6 M9 19h4' },
    MITRE_TECHNIQUE: { label: 'MITRE technique', path: 'M12 2l9 5v10l-9 5-9-5V7Z M8 9h8 M12 9v8' },
    internet: { label: 'Internet', path: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3c-5 5-5 13 0 18 M12 3c5 5 5 13 0 18' },
    database: { label: 'Database', path: 'M20 6c0 2-16 2-16 0s16-2 16 0 M4 6v12c0 4 16 4 16 0V6 M4 12c0 4 16 4 16 0' },
    web: { label: 'Web service', path: 'M3 4h18v16H3Z M3 9h18 M6 6.5h.1 M9 6.5h.1 M9 12l-3 3 3 3 M15 12l3 3-3 3' },
    mail: { label: 'Mail / email security', path: 'M3 5h18v14H3Z M3 5l9 8 9-8 M3 19l6-7 M21 19l-6-7' },
    remote: { label: 'Remote access', path: 'M3 4h18v14H3Z M8 8l3 3-3 3 M13 14h4 M8 21h8 M12 18v3' },
    admin: { label: 'Management service', path: 'M6 3v4 M6 11v10 M12 3v10 M12 17v4 M18 3v4 M18 11v10 M3 7h6v4H3Z M9 13h6v4H9Z M15 7h6v4h-6Z' },
    server: { label: 'Host / server', path: 'M4 3h16v8H4Z M4 13h16v8H4Z M7 7h.1 M7 17h.1 M12 7h5 M12 17h5' },
};

export function roleOf(node) {
    return node.id === 'internet' ? 'internet' : (NODE_ROLES[node.role] ? node.role : 'server');
}

export function iconSvg(role) {
    const spec = NODE_ROLES[role] || NODE_ROLES.server;
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${spec.path}"/></svg>`;
}

const paths = new Map();
export function drawRoleIcon(ctx, role, x, y, size, color = '#edf1f6') {
    const key = NODE_ROLES[role] ? role : 'server';
    if (!paths.has(key)) paths.set(key, new Path2D(NODE_ROLES[key].path));
    ctx.save();
    ctx.translate(x - size / 2, y - size / 2);
    ctx.scale(size / 24, size / 24);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.8;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.stroke(paths.get(key));
    ctx.restore();
}
