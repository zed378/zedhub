(() => {
	const root = document.documentElement;
	root.classList.add('js');

	const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

	// 1. Theme toggle (respects system preference by default, no cookies).
	const themeBtn = document.querySelector('[data-theme-toggle]');
	const accessImg = document.querySelector('.access picture img');
	const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

	const applyTheme = (theme) => {
		root.dataset.theme = theme;
		if (themeBtn) {
			const isDark = theme === 'dark';
			themeBtn.setAttribute('aria-pressed', String(isDark));
			const label = isDark ? themeBtn.dataset.labelLight : themeBtn.dataset.labelDark;
			if (label) themeBtn.textContent = label;
		}
		if (accessImg && accessImg.dataset.light && accessImg.dataset.dark) {
			accessImg.src = theme === 'dark' ? accessImg.dataset.dark : accessImg.dataset.light;
		}
	};

	const initialTheme = darkQuery.matches ? 'dark' : 'light';
	applyTheme(initialTheme);

	if (themeBtn) {
		themeBtn.addEventListener('click', () => {
			applyTheme(root.dataset.theme === 'dark' ? 'light' : 'dark');
		});
	}

	// 2. Interactive topology path switcher (direct vs relay).
	const topoCard = document.querySelector('[data-topology]');
	const pathBtns = [...document.querySelectorAll('[data-path-btn]')];
	const pathNote = document.querySelector('[data-path-note]');

	if (topoCard && pathBtns.length > 0) {
		const setPath = (mode) => {
			topoCard.dataset.path = mode;
			for (const btn of pathBtns) {
				btn.setAttribute('aria-pressed', String(btn.dataset.pathBtn === mode));
			}
			if (pathNote) {
				const text = mode === 'relay' ? pathNote.dataset.noteRelay : pathNote.dataset.noteDirect;
				if (text) pathNote.textContent = text;
			}
		};
		setPath('direct');
		for (const btn of pathBtns) {
			btn.addEventListener('click', () => {
				const mode = btn.dataset.pathBtn;
				if (mode) setPath(mode);
			});
		}
	}

	// 3. Implementation status filter.
	const filterBtns = [...document.querySelectorAll('[data-status-filter]')];
	const statusItems = [...document.querySelectorAll('.states li[data-kind]')];

	if (filterBtns.length > 0 && statusItems.length > 0) {
		const setFilter = (kind) => {
			for (const btn of filterBtns) {
				btn.setAttribute('aria-pressed', String(btn.dataset.statusFilter === kind));
			}
			for (const item of statusItems) {
				const match = kind === 'all' || item.dataset.kind === kind;
				item.hidden = !match;
			}
		};
		for (const btn of filterBtns) {
			btn.addEventListener('click', () => {
				const kind = btn.dataset.statusFilter;
				if (kind) setFilter(kind);
			});
		}
	}

	// 4. Interactive 5x5 NAT matrix pair inspector.
	const natTable = document.querySelector('#connections table');
	const natReadout = document.querySelector('[data-nat-readout]');

	if (natTable && natReadout) {
		const colNames = [...natTable.querySelectorAll('thead th')].slice(1).map((th) => th.querySelector('.vh')?.textContent?.trim() ?? '');
		const cells = [...natTable.querySelectorAll('tbody td')];

		const inspectCell = (cell, lock) => {
			const row = cell.closest('tr');
			if (!row) return;
			const rowName = row.querySelector('th')?.textContent?.replace(/^\d+\s*/, '').trim() ?? '';
			const colIndex = [...row.children].indexOf(cell) - 1;
			const colName = colNames[colIndex] ?? '';
			const result = cell.textContent?.trim() ?? '';
			const isRelay = cell.classList.contains('via');
			const sep = natReadout.dataset.sep ?? ' + ';
			const label = isRelay ? (natReadout.dataset.relay ?? result) : (natReadout.dataset.direct ?? result);
			natReadout.textContent = `${rowName}${sep}${colName}: ${label}`;
			natReadout.dataset.state = isRelay ? 'relay' : 'direct';

			if (lock) {
				for (const c of cells) c.removeAttribute('data-selected');
				cell.setAttribute('data-selected', 'true');
			}
		};

		for (const cell of cells) {
			cell.addEventListener('mouseenter', () => inspectCell(cell, false));
			cell.addEventListener('click', () => inspectCell(cell, true));
		}
	}

	// 5. CLI command copy feedback.
	for (const btn of document.querySelectorAll('[data-copy]')) {
		btn.addEventListener('click', async () => {
			const value = btn.dataset.copy;
			if (!value) return;
			const original = btn.dataset.labelDefault ?? btn.textContent;
			btn.dataset.labelDefault = original ?? '';
			try {
				await navigator.clipboard?.writeText(value);
				btn.textContent = btn.dataset.labelCopied ?? 'Copied';
				btn.dataset.copied = 'true';
			} catch {
				btn.textContent = value;
			}
			window.setTimeout(() => {
				btn.textContent = original;
				delete btn.dataset.copied;
			}, 1800);
		});
	}

	// 6. Scroll-triggered reveal & active navigation state.
	const revealEls = [...document.querySelectorAll('[data-reveal]')];
	if (reducedMotion.matches || !('IntersectionObserver' in window)) {
		for (const el of revealEls) el.classList.add('is-visible');
	} else {
		const io = new IntersectionObserver(
			(entries) => {
				for (const entry of entries) {
					if (entry.isIntersecting) {
						entry.target.classList.add('is-visible');
						io.unobserve(entry.target);
					}
				}
			},
			{ threshold: 0.08, rootMargin: '0px 0px -24px 0px' }
		);
		for (const el of revealEls) io.observe(el);
	}

	const navLinks = [...document.querySelectorAll('.top nav a[href^="#"]')];
	const sections = navLinks
		.map((a) => {
			const id = a.getAttribute('href')?.slice(1);
			return id ? document.getElementById(id) : null;
		})
		.filter(Boolean);

	if ('IntersectionObserver' in window && sections.length > 0) {
		const navIo = new IntersectionObserver(
			(entries) => {
				for (const entry of entries) {
					if (!entry.isIntersecting) continue;
					const id = `#${entry.target.id}`;
					for (const link of navLinks) {
						if (link.getAttribute('href') === id) link.setAttribute('aria-current', 'location');
						else link.removeAttribute('aria-current');
					}
				}
			},
			{ rootMargin: '-35% 0px -55% 0px' }
		);
		for (const sec of sections) navIo.observe(sec);
	}
})();
