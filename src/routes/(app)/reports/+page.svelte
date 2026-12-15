<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import { can, type ReportType } from '#lib/types.js';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const canCreate = $derived(can(data.session, 'reports.create'));
	const fmt = (iso: string) =>
		new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

	const reportTypes: { value: ReportType; label: string }[] = [
		{ value: 'full_vulnerability', label: 'Full vulnerability assessment' },
		{ value: 'executive_summary', label: 'Executive security summary' },
		{ value: 'technical_vulnerability', label: 'Technical vulnerability report' },
		{ value: 'asset_specific', label: 'Asset-specific report' },
		{ value: 'compliance_assessment', label: 'Compliance assessment report' },
		{ value: 'remediation_progress', label: 'Remediation progress report' },
		{ value: 'historical_comparison', label: 'Historical comparison report' }
	];
</script>

<svelte:head><title>Reports · VULNEX</title></svelte:head>

<h1 class="text-xl font-semibold tracking-tight">Security reports</h1>
<p class="mt-1 text-sm text-slate-600">
	Generate audit-ready vulnerability, executive, compliance, and remediation reports backed by real
	database findings, and export as PDF, HTML, CSV, or JSON.
</p>

<Notice message={form?.error} success={form?.notice} />

{#if canCreate}
	<section class="mt-6 rounded-md border border-slate-200 bg-white p-5">
		<h2 class="text-sm font-semibold">Generate new report</h2>
		<form method="POST" action="?/generate" class="mt-3 grid gap-3 md:grid-cols-3">
			<label class="text-xs font-medium text-slate-700">
				Report type
				<select
					name="report_type"
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					{#each reportTypes as rt (rt.value)}
						<option value={rt.value}>{rt.label}</option>
					{/each}
				</select>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Custom title (optional)
				<input
					name="title"
					placeholder="e.g. Q4 External Assessment"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Scope to single asset (optional)
				<select
					name="asset_id"
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					<option value="">All tenant assets</option>
					{#each data.assets as a (a.id)}
						<option value={a.id}>{a.target} {a.name ? `(${a.name})` : ''}</option>
					{/each}
				</select>
			</label>
			<div class="md:col-span-3">
				<button
					class="rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
					>Generate report</button
				>
			</div>
		</form>
	</section>
{/if}

<section class="mt-6 rounded-md border border-slate-200 bg-white">
	<h2 class="border-b border-slate-200 px-4 py-2.5 text-sm font-medium">
		Generated reports ({data.reports.length})
	</h2>
	{#if data.reports.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">No reports generated yet.</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="text-xs text-slate-500">
				<tr>
					<th class="px-4 py-2 font-medium">Title</th>
					<th class="px-4 py-2 font-medium">Type</th>
					<th class="px-4 py-2 text-right font-medium">Findings</th>
					<th class="px-4 py-2 font-medium">Generated</th>
					<th class="px-4 py-2 text-right font-medium">Export</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100">
				{#each data.reports as r (r.id)}
					<tr>
						<td class="px-4 py-2 font-medium">{r.title}</td>
						<td class="px-4 py-2 text-xs text-slate-600">{r.report_type.replaceAll('_', ' ')}</td>
						<td class="px-4 py-2 text-right text-xs tabular-nums">
							{Number(r.summary.total_findings ?? 0)}
						</td>
						<td class="px-4 py-2 text-xs text-slate-500">{fmt(r.created_at)}</td>
						<td class="px-4 py-2 text-right text-xs">
							{#each ['pdf', 'html', 'csv', 'json'] as fmtKey (fmtKey)}
								<!-- eslint-disable svelte/no-navigation-without-resolve -- direct download endpoint -->
								<a
									href="/reports/{r.id}/export?format={fmtKey}"
									class="ml-1.5 rounded border border-slate-200 px-2 py-0.5 uppercase hover:bg-slate-50"
									>{fmtKey}</a
								>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{/each}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</section>
