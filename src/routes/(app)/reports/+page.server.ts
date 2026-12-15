import { fail } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { AssetPage, ReportItem } from '#lib/types.js';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, locals, url }) => {
	requireSession(locals, url);
	const [reports, assets] = await Promise.all([
		api<ReportItem[]>(fetch, '/api/v1/reports', { token: locals.token }).catch(() => []),
		api<AssetPage>(fetch, '/api/v1/assets?limit=200&status=active', { token: locals.token }).catch(
			() => ({ items: [], total: 0 })
		)
	]);
	return { reports, assets: assets.items };
};

export const actions: Actions = {
	generate: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const report_type = String(fd.get('report_type') ?? 'full_vulnerability');
		const title = String(fd.get('title') ?? '').trim() || undefined;
		const asset_id = String(fd.get('asset_id') ?? '').trim() || undefined;
		try {
			await api(fetch, '/api/v1/reports', {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { report_type, title, asset_id }
			});
			return { notice: 'Security assessment report generated.' };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	}
};
