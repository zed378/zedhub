<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import Title from '#lib/components/Title.svelte';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { NetworkDns, SplitRoute, Versioned } from '#lib/manage.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const dns = new Loaded(() => manage.networkDns(net));

	let editing = $state.raw<Versioned<NetworkDns> | undefined>();
	let enabled = $state(false);
	let lines = $state('');
	let wrong = $state<Key | undefined>();

	function edit(d: Versioned<NetworkDns>) {
		enabled = d.value.enabled;
		lines = d.value.splitRoutes.map((r) => [r.domain, ...r.servers].join(' ')).join('\n');
		wrong = undefined;
		editing = d;
	}

	function parse(): SplitRoute[] {
		return lines
			.split('\n')
			.map((line) => line.trim().split(/[\s,]+/))
			.filter(([domain]) => domain)
			.map(([domain = '', ...servers]) => ({ domain, servers }));
	}

	function check() {
		wrong = parse().some((r) => r.servers.length === 0) ? 'dns.needServer' : undefined;
		return wrong && 'dns-routes';
	}
</script>

<Title text={t('dns.title')} />
<h1>{t('dns.title')}</h1>
<p>{t('dns.text')}</p>

<Loads from={dns}>
	{#snippet children(current)}
		{const d = $derived(current.value)}
		<dl class="facts">
			<dt>{t('dns.names')}</dt>
			<dd>{t(d.enabled ? 'dns.on' : 'dns.off')}</dd>
			<dt>{t('dns.domain')}</dt>
			<dd class="code-text">{d.networkDomain ?? t('dns.noDomain')}</dd>
		</dl>
		<h2>{t('dns.routes')}</h2>
		{#if d.splitRoutes.length === 0}
			<p>{t('dns.noRoutes')}</p>
		{:else}
			<ul class="rows" aria-label={t('dns.routes')}>
				{#each d.splitRoutes as r (r.domain)}
					<li>
						<h3 class="row code-text">{r.domain}</h3>
						<dl class="pairs"><div><dt>{t('dns.servers')}</dt><dd class="code-text">{r.servers.join(', ')}</dd></div></dl>
					</li>
				{/each}
			</ul>
		{/if}
		{#if can(session.user, 'network:update', net)}
			<button type="button" aria-expanded={editing !== undefined} onclick={() => edit(current)}>{t('dns.edit')}</button>
		{/if}
		{#if editing}
			{const from = $derived(editing)}
			<Action
				title={t('dns.edit')}
				label={t('manage.save')}
				run={(csrf) => manage.setNetworkDns(csrf, net, from.etag, { enabled, splitRoutes: parse() })}
				{check}
				ondone={() => {
					editing = undefined;
					outcome.say('dns.saved');
					void dns.load();
				}}
				oncancel={() => (editing = undefined)}
				onstale={dns.load}
				explain={{ 'invalid-request': 'dns.invalid' }}
			>
				<Tick id="dns-enabled" label={t('dns.enable')} bind:checked={enabled} />
				<div class="field">
					<label for="dns-routes">{t('dns.routes')}</label>
					<textarea
						id="dns-routes"
						rows="5"
						bind:value={lines}
						spellcheck="false"
						autocapitalize="none"
						aria-invalid={wrong ? true : undefined}
						aria-describedby={wrong ? 'dns-routes-error dns-routes-hint' : 'dns-routes-hint'}
					></textarea>
					<p class="hint" id="dns-routes-hint">{t('dns.routesHint')}</p>
					{#if wrong}<p class="field-error" id="dns-routes-error">{t(wrong)}</p>{/if}
				</div>
			</Action>
		{/if}
	{/snippet}
</Loads>
