import { error } from '@sveltejs/kit';
import { ApiError, api } from '#lib/server/api.js';
import { requireSession } from '#lib/server/session.js';
import type { ComplianceAssessmentDetail } from '#lib/types.js';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, fetch, locals, url }) => {
	requireSession(locals, url);
	const statusFilter = url.searchParams.get('status') || '';
	const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
	try {
		const assessment = await api<ComplianceAssessmentDetail>(
			fetch,
			`/api/v1/compliance/assessments/${params.id}${qs}`,
			{ token: locals.token }
		);
		return { assessment, statusFilter };
	} catch (e) {
		if (e instanceof ApiError) error(e.status, e.detail);
		throw e;
	}
};
