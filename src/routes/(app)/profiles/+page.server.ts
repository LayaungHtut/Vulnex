import { fail } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { ScanProfileItem } from '#lib/types.js';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, locals, url }) => {
	requireSession(locals, url);
	const profiles = await api<ScanProfileItem[]>(fetch, '/api/v1/scan-profiles', {
		token: locals.token
	}).catch(() => []);
	return { profiles };
};

export const actions: Actions = {
	create: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const name = String(fd.get('name') ?? '').trim();
		const description = String(fd.get('description') ?? '').trim();
		const engine = String(fd.get('engine') ?? 'builtin');
		const intensity = String(fd.get('intensity') ?? 'safe');
		const timeout_seconds = Number(fd.get('timeout_seconds') ?? 1800) || 1800;
		const is_default = fd.get('is_default') === 'on';
		try {
			await api(fetch, '/api/v1/scan-profiles', {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { name, description, engine, intensity, timeout_seconds, is_default }
			});
			return { notice: `Scan profile "${name}" created.` };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	delete: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		try {
			await api(fetch, `/api/v1/scan-profiles/${id}`, {
				method: 'DELETE',
				token: locals.token,
				clientAddress: getClientAddress()
			});
			return { notice: 'Scan profile deleted.' };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	}
};
