import { fail } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { AssetPage, ScanScheduleItem } from '#lib/types.js';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, locals, url }) => {
	requireSession(locals, url);
	const [schedules, assets] = await Promise.all([
		api<ScanScheduleItem[]>(fetch, '/api/v1/scan-schedules', { token: locals.token }).catch(
			() => []
		),
		api<AssetPage>(fetch, '/api/v1/assets?limit=200&status=active', { token: locals.token }).catch(
			() => ({ items: [], total: 0 })
		)
	]);
	return { schedules, assets: assets.items };
};

export const actions: Actions = {
	create: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const name = String(fd.get('name') ?? '').trim();
		const engine = String(fd.get('engine') ?? 'builtin');
		const cron_expression = String(fd.get('cron_expression') ?? '').trim();
		const asset_ids = fd.getAll('asset_ids').map(String).filter(Boolean);
		if (!asset_ids.length) return fail(422, { error: 'Select at least one authorized asset.' });
		try {
			await api(fetch, '/api/v1/scan-schedules', {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { name, engine, cron_expression, asset_ids, enabled: true }
			});
			return { notice: `Schedule "${name}" created.` };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	toggle: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		const enabled = fd.get('enabled') === 'true';
		try {
			await api(fetch, `/api/v1/scan-schedules/${id}`, {
				method: 'PATCH',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { enabled }
			});
			return { notice: enabled ? 'Schedule enabled.' : 'Schedule paused.' };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	},

	delete: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const id = String(fd.get('id') ?? '');
		try {
			await api(fetch, `/api/v1/scan-schedules/${id}`, {
				method: 'DELETE',
				token: locals.token,
				clientAddress: getClientAddress()
			});
			return { notice: 'Schedule deleted.' };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	}
};
