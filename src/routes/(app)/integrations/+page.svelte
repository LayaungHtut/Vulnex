<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import { can } from '#lib/types.js';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();

	const canManage = $derived(can(data.session, 'integrations.manage'));
	const canRun = $derived(can(data.session, 'scans.run'));
	let selectedEngine = $state('openvas');

	const healthBadge: Record<string, string> = {
		healthy: 'bg-emerald-50 text-emerald-800 border-emerald-200',
		degraded: 'bg-amber-50 text-amber-800 border-amber-200',
		unreachable: 'bg-red-50 text-red-800 border-red-200',
		unconfigured: 'bg-slate-100 text-slate-600 border-slate-200'
	};
</script>

<svelte:head><title>Scanner integrations · VULNEX</title></svelte:head>

<h1 class="text-xl font-semibold tracking-tight">Scanner integrations</h1>
<p class="mt-1 text-sm text-slate-600">
	Connect modular open-source scanning and compliance engines (OpenVAS, Wazuh, OpenSCAP, Nuclei,
	DefectDojo). Credentials are encrypted at rest with AES-256-GCM and never returned to the browser.
</p>

<Notice message={form?.error} success={form?.notice} />

<section aria-labelledby="configured" class="mt-6">
	<h2 id="configured" class="text-sm font-medium text-slate-800">
		Configured engines ({data.integrations.length})
	</h2>
	{#if data.integrations.length === 0}
		<p
			class="mt-2 rounded-md border border-dashed border-slate-300 bg-white px-4 py-6 text-sm text-slate-600"
		>
			No external scanner engines configured yet. Add OpenVAS, Wazuh, OpenSCAP, Nuclei, or
			DefectDojo below.
		</p>
	{:else}
		<div class="mt-3 space-y-3">
			{#each data.integrations as item (item.id)}
				<div class="rounded-md border border-slate-200 bg-white p-4">
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div>
							<div class="flex items-center gap-2">
								<h3 class="text-sm font-semibold">{item.name}</h3>
								<span
									class="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] uppercase"
									>{item.engine}</span
								>
								<span
									class={[
										'rounded border px-2 py-0.5 text-xs capitalize',
										healthBadge[item.health_status] ?? healthBadge.unconfigured
									]}>{item.health_status}</span
								>
							</div>
							<p class="mt-1 font-mono text-xs text-slate-500">
								{item.endpoint_url || 'Local CLI binary'}
								{#if item.detected_version}· {item.detected_version}{/if}
								{#if item.credentials_configured}· Credentials stored{/if}
							</p>
							{#if item.last_health_error}
								<p class="mt-1 text-xs text-red-700">{item.last_health_error}</p>
							{/if}
						</div>
						<div class="flex flex-wrap items-center gap-2">
							<form method="POST" action="?/health">
								<input type="hidden" name="id" value={item.id} />
								<button
									class="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
									>Test health</button
								>
							</form>
							{#if canManage}
								<form method="POST" action="?/delete">
									<input type="hidden" name="id" value={item.id} />
									<button
										class="rounded border border-red-200 px-2.5 py-1 text-xs text-red-700 hover:bg-red-50"
										>Remove</button
									>
								</form>
							{/if}
						</div>
					</div>

					{#if canRun && item.enabled && data.assets.length > 0}
						<form
							method="POST"
							action="?/run"
							class="mt-3 flex flex-wrap items-end gap-2 border-t border-slate-100 pt-3"
						>
							<input type="hidden" name="id" value={item.id} />
							<label class="text-xs text-slate-600">
								Authorized asset
								<select
									name="asset_ids"
									class="mt-1 block rounded border border-slate-300 bg-white px-2 py-1 text-xs"
								>
									{#each data.assets as a (a.id)}
										<option value={a.id}>{a.target} {a.name ? `(${a.name})` : ''}</option>
									{/each}
								</select>
							</label>
							<label class="text-xs text-slate-600">
								Intensity
								<select
									name="intensity"
									class="mt-1 block rounded border border-slate-300 bg-white px-2 py-1 text-xs"
								>
									<option value="safe">Safe (default)</option>
									<option value="standard">Standard</option>
									<option value="deep">Deep</option>
								</select>
							</label>
							<button
								class="rounded bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
								>Run authorized assessment</button
							>
						</form>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</section>

{#if canManage}
	<section
		aria-labelledby="add-engine"
		class="mt-8 rounded-md border border-slate-200 bg-white p-5"
	>
		<h2 id="add-engine" class="text-sm font-semibold">Add scanner integration</h2>
		<form method="POST" action="?/create" class="mt-4 grid gap-4 md:grid-cols-2">
			<label class="text-xs font-medium text-slate-700">
				Engine
				<select
					name="engine"
					bind:value={selectedEngine}
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				>
					{#each data.catalog as cat (cat.kind)}
						<option value={cat.kind}>
							{cat.priority}. {cat.display_name}
						</option>
					{/each}
				</select>
			</label>
			<label class="text-xs font-medium text-slate-700">
				Display name
				<input
					name="name"
					required
					placeholder="e.g. Primary OpenVAS Lab"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<label class="text-xs font-medium text-slate-700 md:col-span-2">
				Endpoint URL (https://, tls://, or unix://; optional for local OpenSCAP/Nuclei CLI)
				<input
					name="endpoint_url"
					placeholder="https://wazuh.internal:55000 or tls://openvas.internal:9390"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-sm"
				/>
			</label>
			{#if selectedEngine === 'openvas' || selectedEngine === 'wazuh'}
				<label class="text-xs font-medium text-slate-700">
					Username
					<input
						name="username"
						autocomplete="off"
						class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
					/>
				</label>
				<label class="text-xs font-medium text-slate-700">
					Password
					<input
						type="password"
						name="password"
						autocomplete="new-password"
						class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
					/>
				</label>
			{:else if selectedEngine === 'defectdojo'}
				<label class="text-xs font-medium text-slate-700 md:col-span-2">
					DefectDojo API v2 Token
					<input
						type="password"
						name="api_key"
						autocomplete="new-password"
						class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
					/>
				</label>
			{/if}
			<label class="text-xs font-medium text-slate-700">
				Timeout (seconds)
				<input
					type="number"
					name="timeout_seconds"
					value="300"
					min="10"
					max="86400"
					class="mt-1 block w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
			</label>
			<label class="flex items-center gap-2 self-end pb-2 text-xs text-slate-700">
				<input type="checkbox" name="verify_tls" checked class="rounded border-slate-300" />
				Verify TLS certificates
			</label>
			<div class="md:col-span-2">
				<button
					class="rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
					>Save integration</button
				>
			</div>
		</form>
	</section>
{/if}

<section aria-labelledby="catalog" class="mt-8">
	<h2 id="catalog" class="text-sm font-medium text-slate-800">Supported open-source engines</h2>
	<div class="mt-3 grid gap-3 md:grid-cols-2">
		{#each data.catalog as cat (cat.kind)}
			<div class="rounded-md border border-slate-200 bg-white p-4 text-sm">
				<div class="flex items-center justify-between">
					<h3 class="font-semibold">{cat.display_name}</h3>
					<span class="text-xs text-slate-500">Priority {cat.priority}</span>
				</div>
				<p class="mt-1 text-xs text-slate-600">{cat.purpose}</p>
				<p class="mt-2 flex flex-wrap gap-1.5">
					{#each cat.capabilities as cap (cap)}
						<span class="rounded bg-slate-100 px-2 py-0.5 text-[11px] text-slate-700">{cap}</span>
					{/each}
				</p>
			</div>
		{/each}
	</div>
</section>
