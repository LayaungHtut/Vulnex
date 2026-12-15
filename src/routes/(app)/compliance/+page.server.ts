import { fail } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { AssetPage, ComplianceAssessment, ComplianceSummary } from '#lib/types.js';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, locals, url }) => {
	requireSession(locals, url);
	const [summary, assessments, assets] = await Promise.all([
		api<ComplianceSummary>(fetch, '/api/v1/compliance/summary', { token: locals.token }).catch(
			() => null
		),
		api<ComplianceAssessment[]>(fetch, '/api/v1/compliance/assessments', {
			token: locals.token
		}).catch(() => []),
		api<AssetPage>(fetch, '/api/v1/assets?limit=200&status=active', { token: locals.token }).catch(
			() => ({ items: [], total: 0 })
		)
	]);
	return { summary, assessments, assets: assets.items };
};

export const actions: Actions = {
	importArf: async ({ request, fetch, locals, getClientAddress }) => {
		const fd = await request.formData();
		const target_host = String(fd.get('target_host') ?? '').trim();
		const asset_id = String(fd.get('asset_id') ?? '').trim() || null;
		const arf_xml = String(fd.get('arf_xml') ?? '').trim();
		if (!target_host || !arf_xml) {
			return fail(422, { error: 'Target host and OpenSCAP ARF/XCCDF XML content are required.' });
		}
		try {
			await api(fetch, '/api/v1/compliance/import-arf', {
				method: 'POST',
				token: locals.token,
				clientAddress: getClientAddress(),
				body: { asset_id, target_host, arf_xml }
			});
			return { notice: `OpenSCAP assessment imported for ${target_host}.` };
		} catch (e) {
			if (e instanceof ApiError) return fail(e.status, { error: e.detail });
			throw e;
		}
	}
};
