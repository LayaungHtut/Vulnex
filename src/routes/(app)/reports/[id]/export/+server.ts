import { error } from '@sveltejs/kit';
import { VULNEX_API_URL } from '$app/env/private';
import { requireSession } from '#lib/server/session.js';
import type { RequestHandler } from './$types';

export const GET: RequestHandler = async ({ params, url, fetch, locals }) => {
	requireSession(locals, url);
	const format = url.searchParams.get('format') || 'pdf';
	const res = await fetch(
		`${VULNEX_API_URL}/api/v1/reports/${encodeURIComponent(params.id)}/export?format=${encodeURIComponent(format)}`,
		{ headers: { authorization: `Bearer ${locals.token}` } }
	);
	if (!res.ok) error(res.status, 'Failed to export report');
	return new Response(res.body, {
		status: 200,
		headers: {
			'content-type': res.headers.get('content-type') ?? 'application/octet-stream',
			'content-disposition':
				res.headers.get('content-disposition') ?? `attachment; filename="report.${format}"`
		}
	});
};
