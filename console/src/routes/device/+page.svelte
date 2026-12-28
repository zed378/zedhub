<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import { onDestroy } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import type { DeviceResult, DeviceReview } from '#lib/types.ts';
	import Field from '#lib/components/Field.svelte';
	import Fingerprint from '#lib/components/Fingerprint.svelte';
	import Submit from '#lib/components/Submit.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import { takeFocus } from '#lib/components/heading.ts';
	import { normalizeDeviceCode } from '#lib/devicecode.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { session } from '#lib/session.svelte.ts';

	type View =
		| { step: 'enter' }
		// The code and the device behind it stay together until the confirmation.
		| { step: 'review'; code: string; device: DeviceReview }
		| { step: 'done'; device: DeviceReview; result: DeviceResult }
		| { step: 'unknown' };

	const { t } = i18n;

	let view = $state.raw<View>({ step: 'enter' });
	let input = $state('');
	let match = $state(false);
	let busy = $state(false);
	let problem = $state('');
	let error = $state<Key | undefined>();
	let gone = false;

	onDestroy(() => {
		gone = true;
		input = '';
	});

	function show(next: View, text = '') {
		view = next;
		input = '';
		match = false;
		error = undefined;
		problem = text;
	}

	async function find(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		const code = normalizeDeviceCode(input);
		error = code === undefined ? 'device.need' : undefined;
		if (code === undefined) return document.getElementById('device-code')?.focus();
		busy = true;
		problem = '';
		try {
			const device = await session.run((csrf) => api.findDevice(csrf, code));
			if (device && !gone) show({ step: 'review', code, device });
		} catch (err) {
			if (gone) return;
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			problem = failure.failure === 'not-found' ? t('device.notFound') : i18n.error(failure);
			document.getElementById('device-code')?.focus();
		} finally {
			busy = false;
		}
	}

	async function confirm(e: SubmitEvent) {
		e.preventDefault();
		if (busy || view.step !== 'review') return;
		error = match ? undefined : 'review.needMatch';
		if (!match) return document.getElementById('match')?.focus();
		const { code, device } = view;
		busy = true;
		problem = '';
		try {
			const result = await session.run((csrf) => api.confirmDevice(csrf, code, device));
			if (result && !gone) show({ step: 'done', device, result });
		} catch (err) {
			if (gone) return;
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			switch (failure.failure) {
				case 'no-reply':
				case 'unexpected':
				case 'internal':
				case 'unavailable':
					// The controller may have confirmed it. Only the device knows.
					show({ step: 'unknown' });
					break;
				case 'rate-limited':
				case 'overloaded':
					problem = i18n.error(failure);
					break;
				case 'fingerprint-mismatch':
					show({ step: 'enter' }, t('review.mismatch'));
					break;
				case 'not-found':
					show({ step: 'enter' }, t('device.notFound'));
					break;
				default:
					show({ step: 'enter' }, i18n.error(failure));
			}
		} finally {
			busy = false;
		}
	}

	const title = $derived.by((): Key => {
		switch (view.step) {
			case 'enter':
				return 'device.title';
			case 'review':
				return 'review.title';
			case 'done':
				return view.result.state === 'active' ? 'done.activeTitle' : 'done.waitTitle';
			case 'unknown':
				return 'done.unknownTitle';
		}
	});
</script>

<Title text={t(title)} />

{#key view}
	<h1 {@attach takeFocus}>{t(title)}</h1>
{/key}

<div role="alert">
	{#if problem}<p class="notice problem">{problem}</p>{/if}
</div>

{#if view.step === 'enter'}
	<p>{t('device.text')}</p>
	<form class="form" method="post" onsubmit={find} novalidate>
		<Field
			id="device-code"
			label={t('device.label')}
			hint={t('device.hint')}
			bind:value={input}
			mono
			autocomplete="off"
			autocapitalize="characters"
			spellcheck={false}
			maxlength={32}
			required
			error={error && t(error)}
		/>
		<Submit {busy} label={t('device.find')} busyLabel={t('device.finding')} />
	</form>
{:else if view.step === 'review'}
	{const device = $derived(view.device)}
	<p>{t('review.text')}</p>
	<h2>{t('review.fingerprint')}</h2>
	<Fingerprint value={device.machineFingerprint} label={t('review.fingerprint')} />
	<dl class="facts">
		<dt>{t('review.purpose')}</dt>
		<dd>{t(device.purpose === 'enroll' ? 'review.enroll' : 'review.reauth')}</dd>
		<dt>{t('review.network')}</dt>
		<dd>{device.networkName}</dd>
		<dt>{t('review.networkId')}</dt>
		<dd class="code-text">{device.networkId}</dd>
		<dt>{t('review.account')}</dt>
		<dd>{session.user?.username}</dd>
		<dt>{t('review.name')}</dt>
		<dd>{device.suggestedName || t('review.noName')}</dd>
		<dt>{t('review.created')}</dt>
		<dd>{i18n.time(device.createdAt)}</dd>
		<dt>{t('review.expires')}</dt>
		<dd>{i18n.time(device.expiresAt)}</dd>
	</dl>
	<form class="form" method="post" onsubmit={confirm} novalidate>
		<Tick id="match" label={t('review.match')} bind:checked={match} error={error && t(error)} />
		<div class="actions">
			<Submit {busy} label={t('review.confirm')} busyLabel={t('review.confirming')} />
			{#if !busy}
				<button type="button" onclick={() => show({ step: 'enter' })}>{t('review.cancel')}</button>
			{/if}
		</div>
	</form>
{:else if view.step === 'done'}
	{const device = $derived(view.device)}
	{const result = $derived(view.result)}
	{#if result.state === 'active'}
		<p>{t(device.purpose === 'enroll' ? 'done.activeEnroll' : 'done.activeReauth')}</p>
	{:else}
		<p>{t('done.waitText')}</p>
	{/if}
	<dl class="facts">
		<dt>{t('review.network')}</dt>
		<dd>{device.networkName}</dd>
		{#if result.state === 'active'}
			<dt>{t('done.nodeId')}</dt>
			<dd class="code-text">{result.nodeId}</dd>
		{:else}
			<dt>{t('done.requestId')}</dt>
			<dd class="code-text">{result.requestId}</dd>
			<dt>{t('done.waitUntil')}</dt>
			<dd>{i18n.time(result.expiresAt)}</dd>
		{/if}
	</dl>
	<button type="button" onclick={() => show({ step: 'enter' })}>{t('done.again')}</button>
{:else}
	<p>{t('done.unknownText')}</p>
	<button class="act" type="button" onclick={() => show({ step: 'enter' })}>{t('login.restart')}</button>
{/if}
