<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import { onDestroy } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import type { LoginResult, SignedIn } from '#lib/types.ts';
	import Field from '#lib/components/Field.svelte';
	import Submit from '#lib/components/Submit.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import { takeFocus } from '#lib/components/heading.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { session } from '#lib/session.svelte.ts';

	type Step = 'password' | 'code' | 'recovery' | 'setup' | 'key' | 'saved' | 'lost';

	const { t } = i18n;

	// The step is not in the address, so the history never leads back into it.
	let step = $state<Step>('password');
	let busy = $state(false);
	let problem = $state('');
	let missing = $state<Partial<Record<'username' | 'password' | 'code' | 'saved', Key>>>({});

	let username = $state('');
	let password = $state('');
	let code = $state('');
	let secret = $state('');
	let codes = $state.raw<string[]>([]);
	let saved = $state(false);
	let done: SignedIn | undefined;
	let gone = false;

	function forget() {
		password = code = secret = '';
		codes = [];
		saved = false;
		done = undefined;
	}

	onDestroy(() => {
		gone = true;
		forget();
	});

	function go(to: Step) {
		forget();
		missing = {};
		step = to;
	}

	function restart(text = '') {
		go('password');
		problem = text;
	}

	function take(result: LoginResult) {
		switch (result.status) {
			case 'totp_required':
				go('code');
				break;
			case 'totp_enrollment_required':
				go('setup');
				break;
			case 'authenticated':
				if (result.recoveryCodes.length === 0) {
					forget();
					session.adopt(result);
					return;
				}
				go('saved');
				codes = result.recoveryCodes;
				done = result;
		}
	}

	/**
	 * A reply that got lost may have opened a session. Asking once shows who is
	 * signed in, but not which request did it.
	 */
	async function afterLostReply(err: ApiError) {
		try {
			const me = await api.me();
			if (gone) return;
			if (step === 'key' && me.user.totpEnabled) {
				go('lost');
				done = me;
				return;
			}
			session.adopt(me);
		} catch {
			if (!gone) restart(step === 'key' ? t('setup.unclear') : i18n.error(err));
		}
	}

	async function send(request: () => Promise<LoginResult>, wrong?: Key) {
		busy = true;
		problem = '';
		try {
			const result = await request();
			if (!gone) take(result);
		} catch (err) {
			if (gone) return;
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			password = code = '';
			if (failure.failure === 'no-reply') await afterLostReply(failure);
			else if (failure.failure === 'login-expired') restart(i18n.error(failure));
			else if (failure.failure === 'totp-already-enabled') restart(i18n.error(failure));
			else problem = failure.failure === 'invalid-credentials' && wrong ? t(wrong) : i18n.error(failure);
		} finally {
			busy = false;
		}
	}

	function focus(id: string) {
		document.getElementById(id)?.focus();
	}

	async function signIn(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		const need = (field: 'username' | 'password', text: Key) => (field === 'username' ? username.trim() : password) ? {} : { [field]: text };
		missing = { ...need('username', 'login.needUsername'), ...need('password', 'login.needPassword') };
		if (missing.username || missing.password) return focus(missing.username ? 'username' : 'password');
		session.notice = null;
		await send(() => api.login(username.trim(), password));
		if (step === 'password' && problem) focus('password');
	}

	async function sendCode(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		const digits = code.replaceAll(/\s/g, '');
		missing = /^[0-9]{6}$/.test(digits) ? {} : { code: 'code.need' };
		if (missing.code) return focus('code');
		await send(() => (step === 'key' ? api.finishSetup(digits) : api.verifyCode(digits)), 'code.wrong');
		if ((step === 'code' || step === 'key') && problem) focus('code');
	}

	async function sendRecovery(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		missing = code.trim() === '' ? { code: 'recovery.need' } : {};
		if (missing.code) return focus('code');
		await send(() => api.verifyRecoveryCode(code.trim()), 'recovery.wrong');
		if (step === 'recovery' && problem) focus('code');
	}

	async function showKey() {
		if (busy) return;
		busy = true;
		problem = '';
		try {
			const setup = await api.startSetup();
			if (gone) return;
			go('key');
			secret = setup.secret;
		} catch (err) {
			if (gone) return;
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			if (failure.failure === 'login-expired' || failure.failure === 'totp-already-enabled') restart(i18n.error(failure));
			else problem = i18n.error(failure);
		} finally {
			busy = false;
		}
	}

	function finish(e: SubmitEvent) {
		e.preventDefault();
		missing = saved ? {} : { saved: 'saved.need' };
		if (missing.saved) return focus('saved');
		enter();
	}

	function enter() {
		const result = done;
		forget();
		if (result) session.adopt(result);
	}

	const titles: Record<Step, Key> = {
		password: 'login.title',
		code: 'code.title',
		recovery: 'recovery.title',
		setup: 'setup.title',
		key: 'setup.keyTitle',
		saved: 'saved.title',
		lost: 'saved.lostTitle'
	};
</script>

<Title text={t(titles[step])} />

{#key step}
	<h1 {@attach takeFocus}>{t(titles[step])}</h1>
{/key}

<div role="alert">
	{#if problem}<p class="notice problem">{problem}</p>{/if}
</div>

{#if step === 'password'}
	{#if session.notice && !problem}
		<p class="notice" role="status">{t(session.notice === 'ended' ? 'login.ended' : 'login.signedOut')}</p>
	{/if}
	<form class="form" method="post" onsubmit={signIn} novalidate>
		<Field
			id="username"
			label={t('login.username')}
			bind:value={username}
			autocomplete="username"
			autocapitalize="none"
			spellcheck={false}
			required
			error={missing.username && t(missing.username)}
		/>
		<Field
			id="password"
			label={t('login.password')}
			type="password"
			bind:value={password}
			autocomplete="current-password"
			required
			error={missing.password && t(missing.password)}
		/>
		<Submit {busy} label={t('login.submit')} busyLabel={t('login.busy')} />
	</form>
{:else if step === 'code' || step === 'recovery'}
	<p>{t(step === 'code' ? 'code.text' : 'recovery.text')}</p>
	<form class="form" method="post" onsubmit={step === 'code' ? sendCode : sendRecovery} novalidate>
		{#if step === 'code'}
			<Field
				id="code"
				label={t('code.label')}
				bind:value={code}
				mono
				inputmode="numeric"
				autocomplete="one-time-code"
				required
				error={missing.code && t(missing.code)}
			/>
		{:else}
			<Field
				id="code"
				label={t('recovery.label')}
				bind:value={code}
				mono
				autocomplete="off"
				autocapitalize="characters"
				spellcheck={false}
				maxlength={64}
				required
				error={missing.code && t(missing.code)}
			/>
		{/if}
		<div class="actions">
			<Submit {busy} label={t('code.submit')} busyLabel={t('code.busy')} />
			<button
				type="button"
				onclick={() => {
					problem = '';
					go(step === 'code' ? 'recovery' : 'code');
				}}>{t(step === 'code' ? 'code.useRecovery' : 'recovery.useApp')}</button
			>
			<button type="button" onclick={() => restart()}>{t('login.restart')}</button>
		</div>
	</form>
{:else if step === 'setup'}
	<p>{t('setup.text')}</p>
	<div class="actions">
		<button class="act" type="button" onclick={showKey} aria-disabled={busy}
			>{busy ? t('setup.starting') : t('setup.start')}</button
		>
		<button type="button" onclick={() => restart()}>{t('login.restart')}</button>
	</div>
{:else if step === 'key'}
	<p>{t('setup.keyText')}</p>
	<dl class="facts">
		<dt>{t('setup.key')}</dt>
		<dd class="key code-text">{(secret.match(/.{1,4}/g) ?? []).join(' ')}</dd>
		<dt>{t('setup.settings')}</dt>
		<dd>{t('setup.settingsValue')}</dd>
	</dl>
	<form class="form" method="post" onsubmit={sendCode} novalidate>
		<Field
			id="code"
			label={t('setup.codeLabel')}
			bind:value={code}
			mono
			inputmode="numeric"
			autocomplete="one-time-code"
			required
			error={missing.code && t(missing.code)}
		/>
		<div class="actions">
			<Submit {busy} label={t('setup.finish')} busyLabel={t('setup.finishing')} />
			<button type="button" onclick={() => restart()}>{t('login.restart')}</button>
		</div>
	</form>
{:else if step === 'saved'}
	<p>{t('saved.text')}</p>
	<ul class="codes code-text" aria-label={t('saved.list')}>
		{#each codes as c (c)}<li>{c}</li>{/each}
	</ul>
	<form class="form" method="post" onsubmit={finish} novalidate>
		<Tick id="saved" label={t('saved.check')} bind:checked={saved} error={missing.saved && t(missing.saved)} />
		<Submit busy={false} label={t('saved.continue')} busyLabel={t('saved.continue')} />
	</form>
{:else}
	<p>{t('saved.lostText')}</p>
	<button class="act" type="button" onclick={enter}>{t('saved.continue')}</button>
{/if}

<style>
	.key {
		font-size: 1.2rem;
	}

	.codes {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr));
		gap: 0.5rem 2rem;
		max-width: 34rem;
		margin: 0 0 1.25rem;
		padding: 1rem 1.25rem;
		border: 1px solid var(--line);
		border-radius: 4px;
		background: var(--plate);
		list-style: none;
	}
</style>
