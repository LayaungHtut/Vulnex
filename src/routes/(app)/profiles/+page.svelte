<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import { can } from '#lib/types.js';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const canManage = $derived(can(data.session, 'scans.run'));
</script>

<svelte:head><title>Scan profiles · VULNEX</title></svelte:head>

<h1 class="text-xl font-semibold tracking-tight">Scan profiles</h1>
<p class="mt-1 text-sm text-slate-600">
	Define reusable assessment configurations and safe intensity limits across built-in discovery and
	external scanning engines.
</p>

<Notice message={form?.error} success={form?.notice} />

<section class="mt-6 rounded-md border border-slate-200 bg-white">
	<h2 class="border-b border-slate-200 px-4 py-2.5 text-sm font-medium">
		Profiles ({data.profiles.length})
	</h2>
	{#if data.profiles.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">
			No custom scan profiles yet. Create a profile below.
		</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="text-xs text-slate-500">
				<tr>
					<th class="px-4 py-2 font-medium">Name</th>
					<th class="px-4 py-2 font-medium">Engine</th>
					<th class="px-4 py-2 font-medium">Intensity</th>
					<th class="px-4 py-2 text-right font-medium">Timeout</th>
					<th class="px-4 py-2 text-right font-medium">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100">
				{#each data.profiles as p (p.id)}
					<tr>
						<td class="px-4 py-2">
							<span class="font-medium">{p.name}</span>
							{#if p.is_default}
								<span class="ml-1.5 rounded bg-slate-100 px-1.5 py-0.5 text-[10px]">Default</span>
							{/if}
							{#if p.description}<p class="text-xs text-slate-500">{p.description}</p>{/if}
						</td>
						<td class="px-4 py-2 text-xs uppercase">{p.engine}</td>
						<td class="px-4 py-2 text-xs capitalize">{p.intensity}</td>
						<td class="px-4 py-2 text-right text-xs tabular-nums">{p.timeout_seconds}s</td>
						<td class="px-4 py-2 text-right">
							{#if canManage}
								<form method="POST" action="?/delete" class="inline">
									<input type="hidden" name="id" value={p.id} />
									<button class="text-xs text-red-700 hover:underline">Delete</button>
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
		<h2 class="text-sm font-semibold">New scan profile</h2>
		<form method="POST" action="?/create" class="mt-3 grid gap-3 md:grid-cols-2">
			<label class="text-xs font-medium text-slate-700">
				Profile name
				<input
					name="name"
					required
					placeholder="e.g. Weekly OpenVAS Standard"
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
				Intensity
				<select
					name="intensity"
					class="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
				>
					<option value="safe">Safe (non-intrusive default)</option>
					<option value="standard">Standard</option>
					<option value="deep">Deep</option>
				</select>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Timeout (seconds)
				<input
					type="number"
					name="timeout_seconds"
					value="1800"
					min="30"
					max="86400"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700 md:col-span-2">
				Description
				<input
					name="description"
					placeholder="Optional notes on scope and expected runtime"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<div class="flex items-center justify-between md:col-span-2">
				<label class="flex items-center gap-2 text-xs text-slate-700">
					<input type="checkbox" name="is_default" class="rounded border-slate-300" />
					Mark as default profile
				</label>
				<button
					class="rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
					>Create profile</button
				>
			</div>
		</form>
	</section>
{/if}
