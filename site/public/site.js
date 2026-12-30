(() => {
	const root = document.documentElement;
	const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');

	// Theme toggle (no cookies, respects OS preference by default).
	const themeBtn = document.querySelector('[data-theme-toggle]');
	const shotImg = document.querySelector('.shot-card picture img');
	const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

	const setTheme = (theme) => {
		root.dataset.theme = theme;
		if (themeBtn) {
			const isDark = theme === 'dark';
			themeBtn.setAttribute('aria-pressed', String(isDark));
			const label = isDark ? themeBtn.dataset.labelLight : themeBtn.dataset.labelDark;
			if (label) themeBtn.textContent = label;
		}
		if (shotImg && shotImg.dataset.light && shotImg.dataset.dark) {
			shotImg.src = theme === 'dark' ? shotImg.dataset.dark : shotImg.dataset.light;
		}
	};

	setTheme(darkQuery.matches ? 'dark' : 'light');
	if (themeBtn) {
		themeBtn.addEventListener('click', () => {
			setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark');
		});
	}

	// Interactive topology simulator (scenarios, direct/relay switch, packet trace).
	const stage = document.querySelector('[data-topology]');
	const scenarioBtns = [...document.querySelectorAll('[data-scenario]')];
	const modeBtns = [...document.querySelectorAll('[data-path-btn]')];
	const traceBtn = document.querySelector('[data-trace-btn]');
	const readout = document.querySelector('[data-sim-readout]');
	let timers = [];

	const stopTrace = () => {
		for (const id of timers) window.clearTimeout(id);
		timers = [];
		if (stage) delete stage.dataset.tracing;
		if (traceBtn) {
			traceBtn.disabled = false;
			if (traceBtn.dataset.idle) traceBtn.textContent = traceBtn.dataset.idle;
		}
	};

	const setPath = (mode) => {
		if (!stage) return;
		stopTrace();
		stage.dataset.path = mode;
		for (const btn of modeBtns) {
			btn.setAttribute('aria-pressed', String(btn.dataset.pathBtn === mode));
		}
		if (readout) {
			const text = mode === 'relay' ? readout.dataset.relay : readout.dataset.direct;
			if (text) readout.textContent = text;
		}
	};

	if (stage) {
		setPath('direct');

		for (const btn of scenarioBtns) {
			btn.addEventListener('click', () => {
				for (const other of scenarioBtns) {
					other.setAttribute('aria-pressed', String(other === btn));
				}
				const mode = btn.dataset.mode === 'relay' ? 'relay' : 'direct';
				setPath(mode);
			});
		}

		for (const btn of modeBtns) {
			btn.addEventListener('click', () => {
				const mode = btn.dataset.pathBtn === 'relay' ? 'relay' : 'direct';
				setPath(mode);
			});
		}

		if (traceBtn && readout) {
			traceBtn.addEventListener('click', () => {
				const mode = stage.dataset.path === 'relay' ? 'relay' : 'direct';
				stopTrace();
				void stage.offsetWidth;
				stage.dataset.tracing = mode;
				traceBtn.disabled = true;
				if (traceBtn.dataset.busy) traceBtn.textContent = traceBtn.dataset.busy;
				if (readout.dataset.origin) readout.textContent = readout.dataset.origin;

				const tMid = reduced.matches ? 250 : 600;
				const tEnd = reduced.matches ? 550 : mode === 'relay' ? 1750 : 1500;
				const tDone = reduced.matches ? 850 : mode === 'relay' ? 2350 : 2050;

				timers.push(
					window.setTimeout(() => {
						const mid = mode === 'relay' ? readout.dataset.midRelay : readout.dataset.midDirect;
						if (mid) readout.textContent = mid;
					}, tMid),
					window.setTimeout(() => {
						if (readout.dataset.dest) readout.textContent = readout.dataset.dest;
					}, tEnd),
					window.setTimeout(() => {
						stopTrace();
					}, tDone)
				);
			});
		}
	}

	// 5x5 NAT matrix inspector.
	const natTable = document.querySelector('#connections table');
	const natBar = document.querySelector('[data-nat-readout]');

	if (natTable && natBar) {
		const cols = [...natTable.querySelectorAll('thead th')]
			.slice(1)
			.map((th) => th.querySelector('.vh')?.textContent?.trim() ?? '');
		const cells = [...natTable.querySelectorAll('tbody td')];

		const inspect = (cell, lock) => {
			const row = cell.closest('tr');
			if (!row) return;
			const rowName = row.querySelector('th')?.textContent?.replace(/^\d+\s*/, '').trim() ?? '';
			const colIndex = [...row.children].indexOf(cell) - 1;
			const colName = cols[colIndex] ?? '';
			const isRelay = cell.classList.contains('via');
			const sep = natBar.dataset.sep ?? ' + ';
			const label = isRelay ? (natBar.dataset.relay ?? 'relay') : (natBar.dataset.direct ?? 'direct');
			natBar.textContent = `${rowName}${sep}${colName}: ${label}`;
			natBar.dataset.state = isRelay ? 'relay' : 'direct';

			if (lock) {
				for (const c of cells) c.removeAttribute('data-selected');
				cell.setAttribute('data-selected', 'true');
			}
		};

		for (const cell of cells) {
			cell.addEventListener('mouseenter', () => inspect(cell, false));
			cell.addEventListener('click', () => inspect(cell, true));
		}
	}

	// Status filter.
	const filterBtns = [...document.querySelectorAll('[data-status-filter]')];
	const items = [...document.querySelectorAll('.status-list li[data-kind]')];

	if (filterBtns.length > 0 && items.length > 0) {
		const applyFilter = (kind) => {
			for (const btn of filterBtns) {
				btn.setAttribute('aria-pressed', String(btn.dataset.statusFilter === kind));
			}
			for (const item of items) {
				item.hidden = !(kind === 'all' || item.dataset.kind === kind);
			}
		};
		for (const btn of filterBtns) {
			btn.addEventListener('click', () => {
				if (btn.dataset.statusFilter) applyFilter(btn.dataset.statusFilter);
			});
		}
	}

	// Copy CLI command.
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
})();
