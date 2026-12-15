<script lang="ts">
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const a = $derived(data.assessment);
	const badge: Record<string, string> = {
		passed: 'bg-emerald-50 text-emerald-800 border-emerald-200',
		failed: 'bg-red-50 text-red-800 border-red-200',
		not_applicable: 'bg-slate-100 text-slate-600 border-slate-200',
		unknown: 'bg-amber-50 text-amber-800 border-amber-200'
	};
</script>

<svelte:head><title>{a.benchmark_name} · Compliance · VULNEX</title></svelte:head>

<p class="text-xs text-slate-500">
	<a href={resolve('/(app)/compliance')} class="hover:underline">← Back to compliance</a>
</p>
<h1 class="mt-2 text-xl font-semibold tracking-tight">{a.benchmark_name}</h1>
<p class="mt-1 text-sm text-slate-600">
	Target <code class="font-mono text-xs">{a.target_host}</code> · Engine:
	<span class="uppercase">{a.source_engine}</span> · Framework:
	<span class="uppercase">{a.framework.replace('_', ' ')}</span>
	{#if a.score_percent !== null}· Score: <strong>{a.score_percent}%</strong>{/if}
</p>

<p class="mt-3 rounded border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
	{a.disclaimer}
</p>

<div class="mt-4 flex gap-2 text-xs">
	{#each [['', 'All'], ['failed', `Failed (${a.failed_count})`], ['passed', `Passed (${a.passed_count})`], ['not_applicable', `N/A (${a.not_applicable_count})`], ['unknown', `Unknown (${a.unknown_count})`]] as [val, lbl] (val)}
		<!-- eslint-disable svelte/no-navigation-without-resolve -- href uses resolve() with query filter -->
		<a
			href={val
				? `${resolve('/(app)/compliance/[id]', { id: a.id })}?status=${val}`
				: resolve('/(app)/compliance/[id]', { id: a.id })}
			class={[
				'rounded border px-2.5 py-1',
				data.statusFilter === val
					? 'border-slate-900 bg-slate-900 text-white'
					: 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
			]}>{lbl}</a
		>
		<!-- eslint-enable svelte/no-navigation-without-resolve -->
	{/each}
</div>

<div class="mt-4 space-y-2">
	{#each a.controls as c (c.id)}
		<div class="rounded-md border border-slate-200 bg-white p-4 text-sm">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<span class="font-mono text-xs text-slate-500">{c.control_id}</span>
					<h2 class="font-medium">{c.title}</h2>
				</div>
				<span
					class={[
						'rounded border px-2 py-0.5 text-xs capitalize',
						badge[c.status] ?? badge.unknown
					]}>{c.status.replace('_', ' ')}</span
				>
			</div>
			{#if c.description}<p class="mt-2 text-xs text-slate-600">{c.description}</p>{/if}
			{#if c.remediation}
				<p class="mt-2 rounded bg-slate-50 px-3 py-2 text-xs text-slate-700">
					<strong>Remediation:</strong>
					{c.remediation}
				</p>
			{/if}
			{#if c.frameworks.length}
				<p class="mt-2 flex flex-wrap gap-1">
					{#each c.frameworks as fw (fw)}
						<span class="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600"
							>{fw}</span
						>
					{/each}
				</p>
			{/if}
		</div>
	{:else}
		<p class="rounded-md border border-dashed border-slate-300 bg-white p-6 text-sm text-slate-500">
			No controls match the selected filter.
		</p>
	{/each}
</div>
