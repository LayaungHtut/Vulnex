<script lang="ts">
	import { resolve } from '$app/paths';
	import Notice from '#lib/components/Notice.svelte';
	import { can } from '#lib/types.js';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const canRun = $derived(can(data.session, 'compliance.run'));
	const fmt = (iso: string) =>
		new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
</script>

<svelte:head><title>Compliance &amp; configuration auditing · VULNEX</title></svelte:head>

<h1 class="text-xl font-semibold tracking-tight">Compliance &amp; configuration auditing</h1>
<p class="mt-1 text-sm text-slate-600">
	Security configuration benchmarks from OpenSCAP and Wazuh SCA mapped to CIS Benchmarks, NIST SP
	800-53, NIST CSF, PCI DSS, and ISO/IEC 27001.
</p>

<p class="mt-4 rounded border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
	{data.summary?.disclaimer ??
		'Automated scanner results reflect technical configuration checks and do not constitute formal regulatory certification.'}
</p>

<Notice message={form?.error} success={form?.notice} />

{#if data.summary}
	<div class="mt-5 grid grid-cols-2 gap-3 md:grid-cols-5">
		<div class="rounded-md border border-slate-200 bg-white px-4 py-3">
			<p class="text-xs text-slate-500">Assessments</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums">{data.summary.total_assessments}</p>
		</div>
		<div class="rounded-md border border-slate-200 bg-white px-4 py-3">
			<p class="text-xs text-slate-500">Passed controls</p>
			<p class="mt-1 text-2xl font-semibold text-emerald-700 tabular-nums">
				{data.summary.passed_controls}
			</p>
		</div>
		<div class="rounded-md border border-slate-200 bg-white px-4 py-3">
			<p class="text-xs text-slate-500">Failed controls</p>
			<p class="mt-1 text-2xl font-semibold text-red-700 tabular-nums">
				{data.summary.failed_controls}
			</p>
		</div>
		<div class="rounded-md border border-slate-200 bg-white px-4 py-3">
			<p class="text-xs text-slate-500">Not applicable</p>
			<p class="mt-1 text-2xl font-semibold text-slate-600 tabular-nums">
				{data.summary.not_applicable_controls}
			</p>
		</div>
		<div class="rounded-md border border-slate-200 bg-white px-4 py-3">
			<p class="text-xs text-slate-500">Pass rate</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums">
				{data.summary.overall_pass_rate_percent !== null
					? `${data.summary.overall_pass_rate_percent}%`
					: '—'}
			</p>
		</div>
	</div>
{/if}

<section aria-labelledby="assessments" class="mt-6 rounded-md border border-slate-200 bg-white">
	<h2 id="assessments" class="border-b border-slate-200 px-4 py-2.5 text-sm font-medium">
		Recorded configuration assessments ({data.assessments.length})
	</h2>
	{#if data.assessments.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">
			No compliance assessments recorded yet. Run OpenSCAP or Wazuh SCA from Integrations, or import
			an OpenSCAP ARF XML report below.
		</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="text-xs text-slate-500">
				<tr>
					<th class="px-4 py-2 font-medium">Benchmark</th>
					<th class="px-4 py-2 font-medium">Framework</th>
					<th class="px-4 py-2 font-medium">Host</th>
					<th class="px-4 py-2 font-medium">Engine</th>
					<th class="px-4 py-2 text-right font-medium">Pass / Fail</th>
					<th class="px-4 py-2 text-right font-medium">Score</th>
					<th class="px-4 py-2 font-medium">Assessed</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100">
				{#each data.assessments as a (a.id)}
					<tr>
						<td class="px-4 py-2">
							<a
								href={resolve('/(app)/compliance/[id]', { id: a.id })}
								class="font-medium hover:underline">{a.benchmark_name}</a
							>
						</td>
						<td class="px-4 py-2 text-xs uppercase">{a.framework.replace('_', ' ')}</td>
						<td class="px-4 py-2 font-mono text-xs">{a.target_host}</td>
						<td class="px-4 py-2 text-xs uppercase">{a.source_engine}</td>
						<td class="px-4 py-2 text-right text-xs tabular-nums">
							<span class="text-emerald-700">{a.passed_count}</span> /
							<span class="text-red-700">{a.failed_count}</span>
						</td>
						<td class="px-4 py-2 text-right tabular-nums">
							{a.score_percent !== null ? `${a.score_percent}%` : '—'}
						</td>
						<td class="px-4 py-2 text-xs text-slate-500">{fmt(a.assessed_at)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</section>

{#if canRun}
	<section
		aria-labelledby="import-arf"
		class="mt-6 rounded-md border border-slate-200 bg-white p-5"
	>
		<h2 id="import-arf" class="text-sm font-semibold">Import OpenSCAP ARF / XCCDF XML report</h2>
		<form method="POST" action="?/importArf" class="mt-3 grid gap-3 md:grid-cols-2">
			<label class="text-xs font-medium text-slate-700">
				Target host
				<input
					name="target_host"
					required
					placeholder="e.g. 10.0.1.25 or app-01.internal"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Link to authorized asset (optional)
				<select
					name="asset_id"
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					<option value="">None</option>
					{#each data.assets as asset (asset.id)}
						<option value={asset.id}>{asset.target} {asset.name ? `(${asset.name})` : ''}</option>
					{/each}
				</select>
			</label>
			<label class="text-xs font-medium text-slate-700 md:col-span-2">
				OpenSCAP ARF / XCCDF XML
				<textarea
					name="arf_xml"
					rows="5"
					required
					placeholder="Paste OpenSCAP XCCDF/ARF XML output..."
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
				></textarea>
			</label>
			<div>
				<button
					class="rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
					>Import compliance report</button
				>
			</div>
		</form>
	</section>
{/if}
