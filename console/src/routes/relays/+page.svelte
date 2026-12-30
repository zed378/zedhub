<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Title from '#lib/components/Title.svelte';
	import { relayContactText } from '#lib/connection.ts';
	import { firstOf, isName, isPort } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Relay, RelayInput } from '#lib/manage.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { ReplayKey } from '#lib/replay.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	type What = 'edit' | 'enable' | 'disable' | 'remove';

	const { t } = i18n;
	const list = new Pages((cursor) => manage.relays(cursor));
	const mayChange = $derived(can(session.user, 'relay:manage'));

	const empty = { name: '', hostname: '', tlsServerName: '', tcpPort: '443', udpStunPort: '3478', ipv4Addr: '', ipv6Addr: '', identityPubKey: '' };
	type Form = typeof empty;

	let open = $state.raw<{ what: 'add' } | { what: What; relay: Relay } | undefined>();
	let form = $state<Form>({ ...empty });
	let missing = $state.raw<Missing>({});
	let replay = new ReplayKey();

	function start(what: What, relay: Relay) {
		form = {
			...relay,
			tcpPort: String(relay.tcpPort),
			udpStunPort: String(relay.udpStunPort),
			ipv4Addr: relay.ipv4Addr ?? '',
			ipv6Addr: relay.ipv6Addr ?? ''
		};
		missing = {};
		open = { what, relay };
	}

	function add() {
		form = { ...empty };
		missing = {};
		replay = new ReplayKey();
		open = { what: 'add' };
	}

	const input = (): RelayInput => ({
		name: form.name.trim(),
		hostname: form.hostname.trim(),
		tlsServerName: form.tlsServerName.trim() || form.hostname.trim(),
		tcpPort: Number(form.tcpPort),
		udpStunPort: Number(form.udpStunPort),
		ipv4Addr: form.ipv4Addr.trim() || null,
		ipv6Addr: form.ipv6Addr.trim() || null,
		identityPubKey: form.identityPubKey.trim()
	});

	function check() {
		const need = (ok: boolean, id: string, key: Key) => (ok ? {} : { [id]: key });
		missing = {
			...need(isName(form.name.trim()), 'relay-name', 'network.needName'),
			...need(form.hostname.trim() !== '', 'relay-host', 'relay.needHost'),
			...need(isPort(form.tcpPort), 'relay-tcp', 'relay.needPort'),
			...need(form.udpStunPort === '0' || isPort(form.udpStunPort), 'relay-stun', 'relay.needPort'),
			...need(/^[A-Za-z0-9_-]{43}$/.test(form.identityPubKey.trim()), 'relay-key', 'relay.needKey')
		};
		return firstOf(missing);
	}

	function run(csrf: string, what: What, r: Relay): Promise<unknown> {
		switch (what) {
			case 'edit':
				return manage.updateRelay(csrf, r.relayId, r.etag, input());
			case 'enable':
			case 'disable':
				return manage.updateRelay(csrf, r.relayId, r.etag, { enabled: what === 'enable' });
			case 'remove':
				return manage.deleteRelay(csrf, r.relayId, r.etag);
		}
	}

	function done(key: Key, name: string) {
		open = undefined;
		outcome.say(key, { name });
		void list.load();
	}
</script>

{#snippet field(id: string, key: keyof Form, label: Key, hint?: Key)}
	<Field
		{id}
		label={t(label)}
		bind:value={form[key]}
		autocomplete="off"
		autocapitalize="none"
		spellcheck={false}
		{...hint ? { hint: t(hint) } : {}}
		error={missing[id] && t(missing[id])}
	/>
{/snippet}

{#snippet fields()}
	{@render field('relay-name', 'name', 'manage.name', 'network.nameHint')}
	{@render field('relay-host', 'hostname', 'relay.host')}
	{@render field('relay-tls', 'tlsServerName', 'relay.tls', 'relay.tlsHint')}
	{@render field('relay-tcp', 'tcpPort', 'relay.tcp')}
	{@render field('relay-stun', 'udpStunPort', 'relay.stun', 'relay.stunHint')}
	{@render field('relay-ip4', 'ipv4Addr', 'relay.ip4', 'relay.ipHint')}
	{@render field('relay-ip6', 'ipv6Addr', 'relay.ip6', 'relay.ipHint')}
	{@render field('relay-key', 'identityPubKey', 'relay.key', 'relay.keyHint')}
{/snippet}

<Title text={t('relay.list')} />
<h1>{t('relay.list')}</h1>
<p>{t('relay.text')}</p>
<p class="quiet">{t('relay.contactReset')}</p>

{#if mayChange}
	<button type="button" aria-expanded={open?.what === 'add'} onclick={add}>{t('relay.add')}</button>
	{#if open?.what === 'add'}
		<Action
			title={t('relay.add')}
			label={t('relay.create')}
			run={(csrf) => manage.createRelay(csrf, replay.for(input()), input())}
			{check}
			ondone={(r) => done('relay.created', r.name)}
			oncancel={() => (open = undefined)}
			onstale={list.load}
			explain={{ conflict: 'relay.taken' }}
		>
			{@render fields()}
		</Action>
	{/if}
{/if}

<section aria-label={t('relay.list')}>
	<Rows from={list} label={t('relay.list')} empty={t('relay.none')} key={(r) => r.relayId}>
		{#snippet row(r)}
			<h2 class="row">{r.name}</h2>
			<dl class="pairs">
				<div><dt>{t('node.state')}</dt><dd>{t(r.enabled ? 'relay.on' : 'relay.off')}</dd></div>
				<div><dt>{t('relay.lastContact')}</dt><dd>{relayContactText(r, t, i18n.time)}</dd></div>
				<div><dt>{t('relay.host')}</dt><dd class="code-text">{r.hostname}:{r.tcpPort}</dd></div>
				<div><dt>{t('relay.stun')}</dt><dd class="code-text">{r.udpStunPort}</dd></div>
				{#if r.ipv4Addr || r.ipv6Addr}
					<div>
						<dt>{t('relay.fixed')}</dt>
						<dd class="code-text">{[r.ipv4Addr, r.ipv6Addr].filter(Boolean).join(', ')}</dd>
					</div>
				{/if}
				<div><dt>{t('relay.key')}</dt><dd class="code-text">{r.identityPubKey}</dd></div>
			</dl>
			{#if mayChange && r.etag}
				<div class="actions">
					{#each ['edit', r.enabled ? 'disable' : 'enable', 'remove'] as const as what (what)}
						<button
							type="button"
							aria-label={t(`relay.${what}Of`, { name: r.name })}
							aria-expanded={open?.what === what && open.relay.relayId === r.relayId}
							onclick={() => start(what, r)}>{t(`relay.${what}`)}</button
						>
					{/each}
				</div>
			{/if}
			{#if open && open.what !== 'add' && open.relay.relayId === r.relayId}
				{#key open}
					<!-- svelte-ignore state_referenced_locally: the step keeps what the person saw. -->
					{const { what, relay: seen } = open}
					<Action
						title={t(`relay.${what}Of`, { name: seen.name })}
						text={t(`relay.${what}Text`)}
						label={t(`relay.${what}Yes`)}
						run={(csrf) => run(csrf, what, seen)}
						{...what === 'edit' ? { check } : {}}
						ondone={() => done(`relay.${what}Done`, what === 'edit' ? form.name.trim() : seen.name)}
						oncancel={() => (open = undefined)}
						onstale={list.load}
						explain={{ conflict: 'relay.taken' }}
					>
						{#if what === 'edit'}{@render fields()}{/if}
					</Action>
				{/key}
			{/if}
		{/snippet}
	</Rows>
</section>
