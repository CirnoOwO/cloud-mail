const recipient = 'cirno@kaedeowo.top';
const prefix = 'imap-bridge:cirno:';
const path = '/internal/imap-bridge';

export async function enqueueForImap(env, address, raw) {
	if (address?.toLowerCase() !== recipient || !env.IMAP_BRIDGE_TOKEN) return;
	const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
	const id = Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('');
	const key = prefix + id;
	const existing = await env.kv.get(key, 'stream');
	if (existing) {
		await existing.cancel();
		return;
	}
	await env.kv.put(key, raw);
}

export async function handleImapBridge(request, env, url) {
	const secret = env.IMAP_BRIDGE_TOKEN;
	const presented = request.headers.get('Authorization') || '';
	if (!secret || !await tokenMatches(presented, 'Bearer ' + secret)) {
		return new Response(null, { status: 404 });
	}
	const headers = { 'Cache-Control': 'no-store' };
	if (url.pathname === path && request.method === 'GET') {
		const cursor = url.searchParams.get('cursor') || undefined;
		const result = await env.kv.list({ prefix, cursor, limit: 50 });
		return Response.json({
			ids: result.keys.map(item => item.name.slice(prefix.length)),
			cursor: result.list_complete ? null : result.cursor
		}, { headers });
	}
	const id = url.pathname.slice(path.length + 1);
	if (!/^[a-f0-9]{64}$/.test(id)) return new Response(null, { status: 404, headers });
	const key = prefix + id;
	if (request.method === 'GET') {
		const raw = await env.kv.get(key, 'stream');
		if (!raw) return new Response(null, { status: 404, headers });
		return new Response(raw, { headers: { ...headers, 'Content-Type': 'message/rfc822' } });
	}
	if (request.method === 'DELETE') {
		await env.kv.delete(key);
		return new Response(null, { status: 204, headers });
	}
	return new Response(null, { status: 405, headers });
}

async function tokenMatches(presented, expected) {
	const encoder = new TextEncoder();
	const [a, b] = await Promise.all([
		crypto.subtle.digest('SHA-256', encoder.encode(presented)),
		crypto.subtle.digest('SHA-256', encoder.encode(expected))
	]);
	return crypto.subtle.timingSafeEqual(a, b);
}
