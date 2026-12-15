import { fail } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { AssetPage, EngineCatalogItem, ScannerIntegration } from '#lib/types.js';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, locals, url }) => {
	requireSession(locals, url);
	const [catalog, integrations, assets] = await Promise.all([
		api<EngineCatalogItem[]>(fetch, '/api/v1/integrations/catalog', { token: locals.token }).catch(
			() => []
		),
		api<ScannerIntegration[]>(fetch, '/api/v1/integrations', { token: locals.token }).catch(
			() => []
		),
		api<AssetPage>(fetch, '/api/v1/assets?limit=200&status=active', { token: locals.token }).catch(
			() => ({ items: [], total: 0 })
		)
	]);
	return { catalog, integrations, assets: assets.items };
};

export const actions: Actions = {
	create: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const engine = String(fd.get('engine') ?? '').trim();
		const name = String(fd.get('name') ?? '').trim();
		const endpoint_url = String(fd.get('endpoint_url') ?? '').trim();
		const username = String(fd.get('username') ?? '').trim();
		const password = String(fd.get('password') ?? '').trim();
		const api_key = String(fd.get('api_key') ?? '').trim();
		const verify_tls = fd.get('verify_tls') === 'on';
		const timeout_seconds = Number(fd.get('timeout_seconds') ?? 300) || 300;
		const credentials: Record<string, string> = {};
		if (username) credentials.username = username;
		if (password) credentials.password = password;
		if (api_key) credentials.api_key = api_key;

		try {
			await api(fetch, '/api/v1/integrations', {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: {
					engine,
					name,
					endpoint_url,
					verify_tls,
					timeout_seconds,
					credentials: Object.keys(credentials).length ? credentials : undefined
				}
			});
			return { notice: `Integration "${name}" added.` };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	health: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		try {
			const res = await api<{ status: string; version: string | null; message: string }>(
				fetch,
				`/api/v1/integrations/${id}/health`,
				{ method: 'POST', token: locals.token, clientAddress: getClientAddress() }
			);
			return {
				notice: `Health check: ${res.status}${res.version ? ` (${res.version})` : ''} — ${res.message}`
			};
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	run: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		const asset_ids = fd.getAll('asset_ids').map(String).filter(Boolean);
		const intensity = String(fd.get('intensity') ?? 'safe');
		if (!asset_ids.length) {
			return fail(422, { error: 'Select at least one authorized asset to assess.' });
		}
		try {
			const res = await api<{ message: string }>(fetch, `/api/v1/integrations/${id}/run`, {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { asset_ids, intensity }
			});
			return { notice: res.message };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	delete: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		try {
			await api(fetch, `/api/v1/integrations/${id}`, {
				method: 'DELETE',
				token: locals.token,
				clientAddress: getClientAddress()
			});
			return { notice: 'Integration removed.' };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	}
};
