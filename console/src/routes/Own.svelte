<script lang="ts">
	import { api } from '#lib/api.ts';
	import type { Proof } from '#lib/api.ts';
	import Action from '#lib/components/Action.svelte';
	import Codes from '#lib/components/Codes.svelte';
	import Field from '#lib/components/Field.svelte';
	import ProofFields from '#lib/components/ProofFields.svelte';
	import SetupKey from '#lib/components/SetupKey.svelte';
	import { takeFocus } from '#lib/components/heading.ts';
	import { firstOf, proofMissing } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { LoginResult, User } from '#lib/types.ts';

	let { user }: { user: User } = $props();
	const { t } = i18n;

	type Step = 'password' | 'codes' | 'factor' | 'key' | 'save';

	let step = $state<Step | undefined>();
	let proof = $state<Proof>({ password: '', code: '' });
	let next = $state('');
	let again = $state('');
	let code = $state('');
	let secret = $state('');
	let codes = $state.raw<string[]>([]);
	let missing = $state.raw<Missing>({});
	// The new session of a person who turned the second factor on. Taking it over
	// draws the page again, so it waits until the codes are saved.
	let signedIn: Extract<LoginResult, { status: 'authenticated' }> | undefined;

	function forget() {
		proof = { password: '', code: '' };
		next = again = code = secret = '';
		missing = {};
	}

	function go(to: Step | undefined) {
		forget();
		step = to;
	}

	function checkPassword() {
		const size = new TextEncoder().encode(next).length;
		missing = {
			...proofMissing(proof, user),
			...(size < 12 ? { 'new-password': 'own.needNew' as const } : {}),
			...(size >= 12 && next !== again ? { 'new-again': 'own.needSame' as const } : {})
		};
		return firstOf(missing);
	}

	function checkProof(onlyApp: boolean) {
		missing = proofMissing(proof, user, onlyApp);
		return firstOf(missing);
	}

	function checkCode() {
		missing = /^[0-9]{6}$/.test(code.replaceAll(/\s/g, '')) ? {} : { 'own-code': 'code.need' };
		return firstOf(missing);
	}

	function save(made: string[]) {
		go('save');
		codes = made;
	}

	function done() {
		codes = [];
		step = undefined;
		if (signedIn) {
			const result = signedIn;
			signedIn = undefined;
			session.adopt(result);
		} else {
			outcome.say('own.codesDone');
			void session.check();
		}
	}

	const cancel = () => go(undefined);
</script>

<section>
	{#if step !== 'save' && step !== 'key'}
		<div class="actions">
			<button type="button" aria-expanded={step === 'password'} onclick={() => go('password')}>{t('own.password')}</button>
			{#if user.totpEnabled}
				<button type="button" aria-expanded={step === 'codes'} onclick={() => go('codes')}>{t('own.codes')}</button>
			{:else}
				<button type="button" aria-expanded={step === 'factor'} onclick={() => go('factor')}>{t('own.factor')}</button>
			{/if}
		</div>
	{/if}

	{#if step === 'password'}
		<Action
			title={t('own.password')}
			text={t('own.passwordText')}
			label={t('own.passwordYes')}
			run={(csrf) => api.changePassword(csrf, proof, next)}
			check={checkPassword}
			ondone={() => session.passwordChanged()}
			oncancel={cancel}
			explain={{ 'invalid-credentials': 'proof.wrong', 'no-reply': 'own.passwordUnclear' }}
		>
			<ProofFields bind:proof {missing} />
			<Field
				id="new-password"
				label={t('own.newPassword')}
				hint={t('own.passwordHint')}
				type="password"
				bind:value={next}
				autocomplete="new-password"
				maxlength={128}
				required
				error={missing['new-password'] && t(missing['new-password'])}
			/>
			<Field
				id="new-again"
				label={t('own.repeat')}
				type="password"
				bind:value={again}
				autocomplete="new-password"
				maxlength={128}
				required
				error={missing['new-again'] && t(missing['new-again'])}
			/>
		</Action>
	{:else if step === 'codes'}
		<Action
			title={t('own.codes')}
			text={t('own.codesText')}
			label={t('own.codesYes')}
			run={(csrf) => api.newRecoveryCodes(csrf, proof)}
			check={() => checkProof(true)}
			ondone={save}
			once
			oncancel={cancel}
			explain={{ 'invalid-credentials': 'proof.wrong', 'no-reply': 'own.codesUnclear' }}
		>
			<ProofFields bind:proof {missing} onlyApp />
		</Action>
	{:else if step === 'factor'}
		<Action
			title={t('own.factor')}
			text={t('own.factorText')}
			label={t('setup.start')}
			run={(csrf) => api.startOwnSetup(csrf, proof.password)}
			check={() => checkProof(false)}
			ondone={(setup) => {
				go('key');
				secret = setup.secret;
			}}
			oncancel={cancel}
			explain={{ 'invalid-credentials': 'proof.wrong' }}
		>
			<ProofFields bind:proof {missing} />
		</Action>
	{:else if step === 'key'}
		<Action
			title={t('setup.keyTitle')}
			text={t('setup.keyText')}
			label={t('setup.finish')}
			run={(csrf) => api.finishOwnSetup(csrf, code.replaceAll(/\s/g, ''))}
			check={checkCode}
			ondone={(result) => {
				if (result.status !== 'authenticated') return;
				signedIn = result;
				save(result.recoveryCodes);
			}}
			once
			oncancel={cancel}
			explain={{ 'invalid-credentials': 'code.wrong', 'no-reply': 'own.factorUnclear' }}
		>
			<SetupKey {secret} />
			<Field
				id="own-code"
				label={t('setup.codeLabel')}
				bind:value={code}
				mono
				inputmode="numeric"
				autocomplete="one-time-code"
				required
				error={missing['own-code'] && t(missing['own-code'])}
			/>
		</Action>
	{:else if step === 'save'}
		<h2 {@attach takeFocus}>{t('saved.title')}</h2>
		<Codes {codes} ondone={done} />
	{/if}
</section>
