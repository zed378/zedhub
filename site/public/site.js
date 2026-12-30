(() => {
	// 1. Interactive topology path switcher (direct vs relay).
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

	// 2. Implementation status filter.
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

	// 3. NAT pair picker. It reads its choices and results from the table, so the two cannot disagree.
	const natTable = document.querySelector('#connections table');
	const natPicker = document.querySelector('[data-nat-picker]');

	if (natTable && natPicker) {
		const names = [...natTable.querySelectorAll('thead th')].slice(1).map((th) => th.querySelector('.vh').textContent);
		const rows = [...natTable.querySelectorAll('tbody tr')].map((row) => [...row.querySelectorAll('td')]);
		const [first, second] = natPicker.querySelectorAll('select');
		const readout = natPicker.querySelector('[data-nat-readout]');

		const show = () => {
			for (const cell of rows.flat()) cell.removeAttribute('data-selected');
			const cell = rows[first.selectedIndex][second.selectedIndex];
			cell.setAttribute('data-selected', 'true');
			readout.dataset.state = cell.classList.contains('via') ? 'relay' : 'direct';
			readout.textContent = readout.dataset[readout.dataset.state];
		};
		for (const select of [first, second]) {
			for (const name of names) select.add(new Option(name));
			select.addEventListener('change', show);
		}
		natPicker.hidden = false;
		show();
	}

	// 4. CLI command copy feedback.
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

	// 5. Active navigation state.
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
