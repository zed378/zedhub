<script lang="ts">
	import { beforeNavigate } from '$app/navigation';
	import { tick } from 'svelte';
	import Action from '#lib/components/Action.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Title from '#lib/components/Title.svelte';
	import { ApiError } from '#lib/http.ts';
	import type { Issue } from '#lib/http.ts';
	import { en } from '#lib/i18n/en.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Outdated, Policy, PolicyCheck, Versioned } from '#lib/manage.ts';
	import { nameOf, nodeNames, tagNames, userNames } from '#lib/names.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { placeOf } from '#lib/policytext.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const mayPublish = can(session.user, 'policy:write', net);

	const policy = new Loaded(() => manage.policy(net));
	const nodes = new Loaded(() => nodeNames(net));
	const tags = new Loaded(() => tagNames(net));
	const people = new Loaded(() => userNames(net));
	const versions = new Pages((cursor) => manage.policyVersions(net, cursor));

	/** The policy that the text was made from. A publication names its version. */
	let base = $state.raw<Versioned<Policy> | undefined>();
	let text = $state('');
	let busy = $state(false);
	let problem = $state('');
	let issues = $state.raw<Issue[]>([]);
	/** The text that passed the check, with its result. Another text needs a new check. */
	let passed = $state.raw<{ text: string; check: PolicyCheck; publish: boolean } | undefined>();
	let area = $state<HTMLTextAreaElement>();

	const write = (p: Policy) => JSON.stringify(p.document, null, 2);
	const dirty = $derived(base !== undefined && text !== write(base.value));
	const outdated = $derived(policy.value !== undefined && base !== undefined && policy.value.etag !== base.etag);

	// A newer policy never replaces a text that the person is working on.
	$effect(() => {
		const { value } = policy;
		if (value && (base === undefined || (!dirty && base.etag !== value.etag))) take(value);
	});

	function take(p: Versioned<Policy>) {
		base = p;
		text = write(p.value);
		problem = '';
		issues = [];
		passed = undefined;
	}

	beforeNavigate((to) => {
		if (dirty && session.phase === 'signedIn' && (to.willUnload || !confirm(t('policy.leave')))) to.cancel();
	});

	function refuse(err: ApiError) {
		issues = err.issues;
		if (issues.length > 0) {
			problem = t(err.failure === 'policy-assertion' ? 'policy.testFailed' : 'policy.refused');
			const place = issues[0] && placeOf(text, issues[0]);
			void tick().then(() => {
				area?.focus();
				if (place) area?.setSelectionRange(place.offset, place.offset);
			});
		} else problem = i18n.error(err);
	}

	async function check(publish: boolean) {
		if (busy) return;
		busy = true;
		problem = '';
		issues = [];
		passed = undefined;
		outcome.clear();
		const checked = text;
		try {
			const out = await session.run((csrf) => manage.checkPolicy(csrf, net, checked));
			if (out) passed = { text: checked, check: out, publish };
		} catch (err) {
			refuse(err instanceof ApiError ? err : new ApiError('unexpected'));
		} finally {
			busy = false;
		}
	}

	function reason(code: string): string {
		const key = `issue.${code}`;
		return key in en ? t(key as Key) : code;
	}

	function published(p: Versioned<Policy>) {
		// The page must not fall back to the version that it had before.
		policy.value = p;
		take(p);
		outcome.say('policy.published', { revision: p.value.revision });
		void policy.load();
		void versions.load();
	}
</script>

{#snippet lagging(o: Outdated)}
	{#each [['policy.oldPorts', o.withoutPorts], ['policy.oldRoutes', o.withoutRoutes], ['policy.oldExits', o.withoutExits]] as const as [key, ids] (key)}
		{#if ids.length > 0}
			<div class="notice">
				<p>{t(key)}</p>
				<ul>
					{#each ids as id (id)}<li><a href="/networks/{net}/nodes/{id}">{nameOf(nodes.value, id)}</a></li>{/each}
				</ul>
			</div>
		{/if}
	{/each}
{/snippet}

{#snippet place(issue: Issue)}
	{const at = $derived(placeOf(text, issue))}
	<li>
		{reason(issue.code)}
		{#if issue.pointer}<span class="code-text">{issue.pointer}</span>{/if}
		{#if at}({t('policy.line', { line: String(at.line) })}){/if}
	</li>
{/snippet}

<Title text={t('policy.title')} />
<h1>{t('policy.title')}</h1>

<Loads from={policy}>
	{#snippet children({ value: p })}
		<dl class="facts">
			<dt>{t('policy.revision')}</dt>
			<dd>{p.active ? p.revision : t('policy.noneYet')}</dd>
		</dl>
		{#if !p.active}<p class="notice">{t('policy.legacy')}</p>{/if}
		{#if p.warningCount > 0}
			<div class="notice">
				<p>{t('policy.warnings', { count: String(p.warningCount) })}</p>
				<ul>
					{#each p.warnings as w, i (i)}{@render place(w)}{/each}
				</ul>
			</div>
		{/if}
		{@render lagging(p)}

		<p>{t('policy.text')}</p>
		<form
			method="post"
			onsubmit={(e) => {
				e.preventDefault();
				void check(false);
			}}
			novalidate
		>
			<label for="policy-text">{t('policy.document')}</label>
			<textarea
				id="policy-text"
				rows="22"
				bind:this={area}
				bind:value={text}
				spellcheck="false"
				autocapitalize="none"
				autocomplete="off"
				aria-invalid={issues.length > 0 ? true : undefined}
				aria-describedby="policy-hint policy-problem"
			></textarea>
			<p class="hint" id="policy-hint">{t('policy.hint')}</p>
			<div role="alert" id="policy-problem">
				{#if problem}
					<div class="notice problem">
						{problem}
						{#if issues.length > 0}<ul>{#each issues as issue, i (i)}{@render place(issue)}{/each}</ul>{/if}
					</div>
				{/if}
			</div>
			{#if outdated && dirty}
				<div class="notice">
					<p>{t('policy.newer')}</p>
					<button type="button" onclick={() => policy.value && take(policy.value)}>{t('policy.takeNewer')}</button>
				</div>
			{/if}
			<div class="actions">
				<button type="submit" aria-disabled={busy}>{busy ? t('policy.checking') : t('policy.check')}</button>
				{#if mayPublish}
					<button type="button" aria-disabled={busy} onclick={() => check(true)}>{t('policy.publish')}</button>
				{/if}
				{#if dirty && !busy}
					<button type="button" onclick={() => base && take(base)}>{t('policy.undo')}</button>
				{/if}
			</div>
		</form>

		{#if passed && passed.text === text}
			{const result = $derived(passed)}
			{#if result.publish && base}
				{const from = $derived(base)}
				{#key result}
					<Action
						title={t('policy.publishTitle')}
						text={t('policy.publishText', { tests: String(result.check.tests) })}
						label={t('policy.publishYes')}
						run={(csrf) => manage.publishPolicy(csrf, net, from.etag, result.text)}
						ondone={published}
						oncancel={() => (passed = undefined)}
						onstale={() => Promise.all([policy.load(), versions.load()])}
						onfail={(err) => {
							if (err.issues.length > 0) {
								passed = undefined;
								refuse(err);
							}
						}}
					>
						{@render lagging(result.check)}
					</Action>
				{/key}
			{:else}
				<p class="notice" role="status">{t('policy.passed', { tests: String(result.check.tests) })}</p>
				{@render lagging(result.check)}
			{/if}
		{/if}
	{/snippet}
</Loads>

<section aria-labelledby="ids">
	<h2 id="ids">{t('policy.ids')}</h2>
	<p>{t('policy.idsText')}</p>
	{#each [['node', 'node.list', nodes], ['tag', 'tag.list', tags], ['user', 'user.list', people]] as const as [kind, title, names] (kind)}
		{#if names.value && names.value.size > 0}
			<details>
				<summary>{t(title)}</summary>
				<ul class="rows" aria-label={t(title)}>
					{#each names.value as [id, name] (id)}<li>{name} <span class="code-text">{kind}:{id}</span></li>{/each}
				</ul>
			</details>
		{/if}
	{/each}
</section>

<section aria-labelledby="versions">
	<h2 id="versions">{t('policy.versions')}</h2>
	<Rows from={versions} label={t('policy.versions')} empty={t('policy.noVersions')} key={(v) => v.documentId}>
		{#snippet row(v)}
			<h3 class="row">{t(v.current ? 'policy.versionNow' : 'policy.version', { revision: v.revision })}</h3>
			<dl class="pairs">
				<div><dt>{t('policy.at')}</dt><dd>{i18n.time(v.createdAt)}</dd></div>
				<div><dt>{t('policy.by')}</dt><dd>{nameOf(people.value, v.createdBy)}</dd></div>
			</dl>
		{/snippet}
	</Rows>
</section>

<style>
	details {
		margin-bottom: 0.5rem;
	}

	summary {
		min-height: 2.75rem;
		padding: 0.6rem 0;
		cursor: pointer;
	}

	.notice p,
	.notice ul {
		margin: 0.25rem 0;
	}
</style>
