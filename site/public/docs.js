(() => {
	const root = document.documentElement;
	root.classList.add('js');

	const menu = document.querySelector('[data-menu]');
	const pages = document.getElementById('pages');
	const openMenu = (open) => {
		pages.classList.toggle('open', open);
		menu.setAttribute('aria-expanded', String(open));
	};
	menu.addEventListener('click', () => openMenu(menu.getAttribute('aria-expanded') !== 'true'));
	pages.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' });

	const article = document.querySelector('article');
	for (const pre of article.querySelectorAll('pre')) {
		const frame = document.createElement('div');
		frame.className = 'code';
		const button = document.createElement('button');
		button.type = 'button';
		button.className = 'control';
		button.textContent = article.dataset.copy;
		pre.replaceWith(frame);
		frame.append(button, pre);
		button.addEventListener('click', async () => {
			let done = article.dataset.copied;
			try {
				await navigator.clipboard.writeText(pre.textContent.trim());
			} catch {
				done = article.dataset.copyFailed;
			}
			button.textContent = done;
			setTimeout(() => (button.textContent = article.dataset.copy), 1600);
		});
	}
	// A region that scrolls sideways needs a stop for the keyboard.
	const scrollers = [...article.querySelectorAll('pre, .table')];
	const reach = () => {
		for (const el of scrollers) {
			if (el.scrollWidth > el.clientWidth) el.tabIndex = 0;
			else el.removeAttribute('tabindex');
		}
	};
	reach();
	addEventListener('resize', reach);
	document.fonts.ready.then(reach); // the late font changes the width of a line

	const links = new Map([...document.querySelectorAll('.sections a')].map((a) => [a.hash.slice(1), a]));
	const seen = new IntersectionObserver(
		(entries) => {
			for (const entry of entries) {
				if (!entry.isIntersecting) continue;
				for (const [id, a] of links) {
					if (id === entry.target.id) a.setAttribute('aria-current', 'location');
					else a.removeAttribute('aria-current');
				}
			}
		},
		{ rootMargin: '-10% 0px -70% 0px' }
	);
	for (const h of article.querySelectorAll('h2[id]')) seen.observe(h);

	const search = document.querySelector('[data-search]');
	const input = search.querySelector('input');
	const results = search.querySelector('[data-results]');
	const state = document.getElementById('q-state');
	search.hidden = false;
	const load = () => {
		if (search.dataset.asked) return;
		search.dataset.asked = 'yes';
		const script = document.createElement('script');
		script.src = search.dataset.index;
		script.addEventListener('load', () => find());
		script.addEventListener('error', () => delete search.dataset.asked);
		document.head.append(script);
	};
	const find = () => {
		const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
		results.replaceChildren();
		results.hidden = true;
		state.textContent = '';
		if (words.length === 0 || !window.zedhubDocs) return;
		const found = window.zedhubDocs
			.map((e) => {
				const title = `${e.p} ${e.h}`.toLowerCase();
				const text = e.t.toLowerCase();
				if (!words.every((w) => title.includes(w) || text.includes(w))) return null;
				return { e, score: words.filter((w) => title.includes(w)).length, at: text.indexOf(words[0]) };
			})
			.filter(Boolean)
			.sort((a, b) => b.score - a.score)
			.slice(0, 8);
		for (const { e, at } of found) {
			const a = document.createElement('a');
			a.href = e.u;
			const name = document.createElement('strong');
			name.textContent = e.h ? `${e.p}: ${e.h}` : e.p;
			const from = Math.max(0, at - 40);
			const part = document.createElement('span');
			part.textContent = `${from > 0 ? '…' : ''}${e.t.slice(from, from + 110)}…`;
			a.append(name, part);
			const li = document.createElement('li');
			li.append(a);
			results.append(li);
		}
		if (found.length === 0) {
			const li = document.createElement('li');
			li.textContent = state.dataset.none;
			results.append(li);
		}
		results.hidden = false;
		state.textContent = found.length === 0 ? state.dataset.none : `${found.length} ${state.dataset.some}`;
	};
	input.addEventListener('focus', load);
	input.addEventListener('input', find);
	const step = (move) => {
		const stops = [input, ...results.querySelectorAll('a')];
		stops[stops.indexOf(document.activeElement) + move]?.focus();
	};
	search.addEventListener('keydown', (event) => {
		if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
		event.preventDefault();
		step(event.key === 'ArrowDown' ? 1 : -1);
	});
	results.addEventListener('click', () => (results.hidden = true));
	search.addEventListener('focusout', (event) => {
		if (!search.contains(event.relatedTarget)) results.hidden = true;
	});
	input.addEventListener('focus', () => (results.hidden = results.childElementCount === 0));
	document.addEventListener('keydown', (event) => {
		if (event.key !== 'Escape') return;
		if (!results.hidden) {
			input.focus(); // opens the results again
			results.hidden = true;
		} else if (pages.classList.contains('open')) {
			openMenu(false);
			menu.focus();
		}
	});
})();
