<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import { can } from '#lib/types.js';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const canManage = $derived(can(data.session, 'schedules.manage'));
	const fmt = (iso: string | null) =>
		iso
			? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
			: '—';
</script>

<svelte:head><title>Scan schedules · VULNEX</title></svelte:head>

<h1 class="text-xl font-semibold tracking-tight">Scan schedules</h1>
<p class="mt-1 text-sm text-slate-600">
	Automate recurring assessments against authorized scope groups using 5-field UTC cron expressions.
</p>

<Notice message={form?.error} success={form?.notice} />

<section class="mt-6 rounded-md border border-slate-200 bg-white">
	<h2 class="border-b border-slate-200 px-4 py-2.5 text-sm font-medium">
		Configured schedules ({data.schedules.length})
	</h2>
	{#if data.schedules.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">No recurring scan schedules configured yet.</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="text-xs text-slate-500">
				<tr>
					<th class="px-4 py-2 font-medium">Name</th>
					<th class="px-4 py-2 font-medium">Engine</th>
					<th class="px-4 py-2 font-medium">Cron (UTC)</th>
					<th class="px-4 py-2 font-medium">Next run</th>
					<th class="px-4 py-2 font-medium">Status</th>
					<th class="px-4 py-2 text-right font-medium">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100">
				{#each data.schedules as sc (sc.id)}
					<tr>
						<td class="px-4 py-2">
							<span class="font-medium">{sc.name}</span>
							<p class="text-xs text-slate-500">
								{sc.scope_group_name} · {sc.asset_ids.length} asset(s)
							</p>
						</td>
						<td class="px-4 py-2 text-xs uppercase">{sc.engine}</td>
						<td class="px-4 py-2 font-mono text-xs">{sc.cron_expression}</td>
						<td class="px-4 py-2 text-xs text-slate-600">{fmt(sc.next_run_at)}</td>
						<td class="px-4 py-2 text-xs">
							<span
								class={[
									'rounded border px-2 py-0.5',
									sc.enabled
										? 'border-emerald-200 bg-emerald-50 text-emerald-800'
										: 'border-slate-200 bg-slate-100 text-slate-600'
								]}>{sc.enabled ? 'Active' : 'Paused'}</span
							>
						</td>
						<td class="px-4 py-2 text-right text-xs">
							{#if canManage}
								<form method="POST" action="?/toggle" class="mr-2 inline">
									<input type="hidden" name="id" value={sc.id} />
									<input type="hidden" name="enabled" value={sc.enabled ? 'false' : 'true'} />
									<button class="text-slate-700 hover:underline"
										>{sc.enabled ? 'Pause' : 'Resume'}</button
									>
								</form>
								<form method="POST" action="?/delete" class="inline">
									<input type="hidden" name="id" value={sc.id} />
									<button class="text-red-700 hover:underline">Delete</button>
								</form>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</section>

{#if canManage}
	<section class="mt-6 rounded-md border border-slate-200 bg-white p-5">
		<h2 class="text-sm font-semibold">Create recurring schedule</h2>
		<form method="POST" action="?/create" class="mt-3 grid gap-3 md:grid-cols-2">
			<label class="text-xs font-medium text-slate-700">
				Schedule name
				<input
					name="name"
					required
					placeholder="e.g. Nightly Lab Discovery"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Engine
				<select
					name="engine"
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					<option value="builtin">VULNEX Built-in Discovery</option>
					<option value="openvas">Greenbone OpenVAS</option>
					<option value="wazuh">Wazuh Manager</option>
					<option value="openscap">OpenSCAP Compliance</option>
					<option value="nuclei">ProjectDiscovery Nuclei</option>
				</select>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Cron expression (UTC, 5 fields)
				<input
					name="cron_expression"
					required
					value="0 2 * * 1"
					placeholder="0 2 * * 1"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Authorized asset
				<select
					name="asset_ids"
					required
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					{#each data.assets as a (a.id)}
						<option value={a.id}>{a.target} {a.name ? `(${a.name})` : ''}</option>
					{/each}
				</select>
			</label>
			<div class="md:col-span-2">
				<button
					disabled={data.assets.length === 0}
					class="rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
					>Save schedule</button
				>
			</div>
		</form>
	</section>
{/if}
