<script lang="ts" generics="T">
	import { onDestroy, tick } from 'svelte';
	import type { Snippet } from 'svelte';
	import Submit from '#lib/components/Submit.svelte';
	import { takeFocus } from '#lib/components/heading.ts';
	import { ApiError } from '#lib/http.ts';
	import type { Failure } from '#lib/http.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { session } from '#lib/session.svelte.ts';

	type Props = {
		title: string;
		/** What will happen, to whom. */
		text?: string | undefined;
		label: string;
		run: (csrf: string) => Promise<T>;
		/** Marks wrong fields and gives the ID of the first one. */
		check?: () => string | undefined;
		ondone: (out: T) => void;
		/** The answer has a secret that the controller never shows again. */
		once?: boolean;
		oncancel?: () => void;
		/** Reads the object again, because it is not what the person saw. */
		onstale?: () => unknown;
		onfail?: (err: ApiError) => void;
		explain?: Partial<Record<Failure, Key>>;
		children?: Snippet;
	};

	let { title, text, label, run, check, ondone, once = false, oncancel, onstale, onfail, explain = {}, children }: Props = $props();
	const { t } = i18n;

	const focused = document.activeElement;
	let busy = $state(false);
	let problem = $state('');
	let gone = false;

	outcome.clear();
	onDestroy(() => (gone = true));

	const usual: Partial<Record<Failure, Key>> = {
		'not-found': 'manage.gone',
		conflict: 'manage.conflict',
		'precondition-failed': 'manage.stale',
		'invalid-request': 'manage.invalid',
		// The controller may have done the work before it failed to answer.
		'no-reply': 'manage.unclear',
		unexpected: 'manage.unclear',
		internal: 'manage.unclear',
		unavailable: 'manage.unclear'
	};
	const current: Failure[] = ['invalid-request', 'invalid-credentials', 'rate-limited', 'overloaded', 'password-policy', 'invalid-policy', 'policy-assertion'];

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		problem = '';
		const wrong = check?.();
		if (wrong !== undefined) {
			await tick();
			return document.getElementById(wrong)?.focus();
		}
		busy = true;
		try {
			const out = await session.run(async (csrf) => ({ answer: await run(csrf) }));
			// The person opened another step before the answer came. That step stays,
			// unless a secret would be lost, but the page needs the new state.
			if (out && gone && !once) onstale?.();
			else if (out) ondone(out.answer);
		} catch (err) {
			if (gone) return void onstale?.();
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			const key = explain[failure.failure] ?? usual[failure.failure];
			problem = key ? t(key) : i18n.error(failure);
			onfail?.(failure);
			if (!current.includes(failure.failure)) onstale?.();
		} finally {
			busy = false;
		}
	}

	function cancel() {
		// Safari does not focus a button that is clicked, so the button that is
		// marked as open counts.
		const open = '[aria-expanded=true]';
		const opener = focused?.matches(open) ? focused : (document.querySelector(`main ${open}`) ?? focused);
		oncancel?.();
		if (opener instanceof HTMLElement) void tick().then(() => opener.focus());
	}
</script>

<form class="action" method="post" onsubmit={submit} novalidate>
	<h2 {@attach takeFocus}>{title}</h2>
	{#if text}<p>{text}</p>{/if}
	{@render children?.()}
	<div role="alert">
		{#if problem}<p class="notice problem">{problem}</p>{/if}
	</div>
	<div class="actions">
		<Submit {busy} {label} busyLabel={t('manage.working')} />
		{#if oncancel && !busy}<button type="button" onclick={cancel}>{t('review.cancel')}</button>{/if}
	</div>
</form>
