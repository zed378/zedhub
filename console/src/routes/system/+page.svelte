<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Title from '#lib/components/Title.svelte';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Versioned } from '#lib/manage.ts';
	import { outcome } from '#lib/outcome.svelte.ts';

	const { t } = i18n;
	const health = new Loaded(() => manage.health());
	const dns = new Loaded(() => manage.dnsSettings());

	let editing = $state.raw<Versioned<string> | undefined>();
	let domain = $state('');
	let wrong = $state<Key | undefined>();

	function check() {
		wrong = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain.trim()) ? undefined : 'system.needDomain';
		return wrong && 'base-domain';
	}
</script>

<Title text={t('system.title')} />
<h1>{t('system.title')}</h1>

<section aria-labelledby="health">
	<h2 id="health">{t('system.health')}</h2>
	<Loads from={health}>
		{#snippet children(h)}
			<dl class="facts">
				<dt>{t('system.service')}</dt>
				<dd>{h.status === 'ok' ? t('system.ok') : h.status}</dd>
				<dt>{t('system.database')}</dt>
				<dd>{h.database === 'ok' ? t('system.ok') : h.database}</dd>
			</dl>
			<button type="button" onclick={health.load} aria-disabled={health.busy}>{t('manage.reload')}</button>
		{/snippet}
	</Loads>
</section>

<section aria-labelledby="names">
	<h2 id="names">{t('system.dns')}</h2>
	<p>{t('system.dnsText')}</p>
	<Loads from={dns}>
		{#snippet children(current)}
			<dl class="facts">
				<dt>{t('system.domain')}</dt>
				<dd class="code-text">{current.value}</dd>
			</dl>
			<button
				type="button"
				aria-expanded={editing !== undefined}
				onclick={() => {
					domain = current.value;
					wrong = undefined;
					editing = current;
				}}>{t('system.change')}</button
			>
			{#if editing}
				{const from = $derived(editing)}
				<Action
					title={t('system.change')}
					text={t('system.changeText')}
					label={t('manage.save')}
					run={(csrf) => manage.setDnsSettings(csrf, from.etag, domain.trim())}
					{check}
					ondone={(out) => {
						editing = undefined;
						outcome.say('system.changed', { name: out });
						void dns.load();
					}}
					oncancel={() => (editing = undefined)}
					onstale={dns.load}
				>
					<Field
						id="base-domain"
						label={t('system.domain')}
						hint={t('system.domainHint')}
						bind:value={domain}
						mono
						autocomplete="off"
						autocapitalize="none"
						spellcheck={false}
						required
						error={wrong && t(wrong)}
					/>
				</Action>
			{/if}
		{/snippet}
	</Loads>
</section>
