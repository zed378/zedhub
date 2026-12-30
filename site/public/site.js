(() => {
	const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');

	// Theme switching is handled by theme.js (loaded before paint).

	// 1. Interactive topology panel (scenarios, direct/relay switch, packet trace).
	const panel = document.querySelector('[data-topology]');
	const scenarioBtns = [...document.querySelectorAll('[data-scenario]')];
	const modeBtns = [...document.querySelectorAll('[data-path-btn]')];
	const traceBtn = document.querySelector('[data-trace-btn]');
	const readout = document.querySelector('[data-sim-readout]');
	let timers = [];

	const stopTrace = () => {
		for (const id of timers) window.clearTimeout(id);
		timers = [];
		if (panel) delete panel.dataset.tracing;
		if (traceBtn) {
			traceBtn.disabled = false;
			if (traceBtn.dataset.idle) traceBtn.textContent = traceBtn.dataset.idle;
		}
	};

	const setPath = (mode) => {
		if (!panel) return;
		stopTrace();
		panel.dataset.path = mode;
		for (const btn of modeBtns) {
			btn.setAttribute('aria-pressed', String(btn.dataset.pathBtn === mode));
		}
		if (readout) {
			const text = mode === 'relay' ? readout.dataset.relay : readout.dataset.direct;
			if (text) readout.textContent = text;
		}
	};

	const runTrace = () => {
		if (!panel || !readout) return;
		const mode = panel.dataset.path === 'relay' ? 'relay' : 'direct';
		stopTrace();
		void panel.offsetWidth;
		panel.dataset.tracing = mode;
		if (traceBtn) {
			traceBtn.disabled = true;
			if (traceBtn.dataset.busy) traceBtn.textContent = traceBtn.dataset.busy;
		}
		if (readout.dataset.origin) readout.textContent = readout.dataset.origin;

		const tMid = reduced.matches ? 250 : 580;
		const tEnd = reduced.matches ? 520 : mode === 'relay' ? 1700 : 1450;
		const tDone = reduced.matches ? 800 : mode === 'relay' ? 2300 : 2000;

		timers.push(
			window.setTimeout(() => {
				const mid = mode === 'relay' ? readout.dataset.midRelay : readout.dataset.midDirect;
				if (mid) readout.textContent = mid;
			}, tMid),
			window.setTimeout(() => {
				if (readout.dataset.dest) readout.textContent = readout.dataset.dest;
			}, tEnd),
			window.setTimeout(stopTrace, tDone)
		);
	};

	if (panel) {
		setPath('direct');
		for (const btn of scenarioBtns) {
			btn.addEventListener('click', () => {
				for (const other of scenarioBtns) {
					other.setAttribute('aria-pressed', String(other === btn));
				}
				const mode = btn.dataset.mode === 'relay' ? 'relay' : 'direct';
				setPath(mode);
				if (!reduced.matches) runTrace();
			});
		}
		for (const btn of modeBtns) {
			btn.addEventListener('click', () => {
				const mode = btn.dataset.pathBtn === 'relay' ? 'relay' : 'direct';
				setPath(mode);
			});
		}
		if (traceBtn) traceBtn.addEventListener('click', runTrace);
	}

	// 2. Interactive 5x5 NAT matrix inspector.
	const natTable = document.querySelector('#connections table');
	const natReadout = document.querySelector('[data-nat-readout]');

	if (natTable && natReadout) {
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
			const sep = natReadout.dataset.sep ?? ' + ';
			const label = isRelay ? (natReadout.dataset.relay ?? 'relay') : (natReadout.dataset.direct ?? 'direct');
			natReadout.textContent = `${rowName}${sep}${colName}: ${label}`;
			natReadout.dataset.state = isRelay ? 'relay' : 'direct';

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

	// 3. Interactive trust-boundary zone inspector.
	const trustTabs = [...document.querySelectorAll('[data-trust-select]')];
	const trustPanels = [...document.querySelectorAll('[data-trust-panel]')];

	if (trustTabs.length > 0 && trustPanels.length > 0) {
		const selectZone = (zone) => {
			for (const tab of trustTabs) {
				tab.setAttribute('aria-selected', String(tab.dataset.trustSelect === zone));
			}
			for (const p of trustPanels) {
				p.dataset.active = String(p.dataset.trustPanel === zone);
			}
		};
		for (const tab of trustTabs) {
			tab.addEventListener('click', () => {
				if (tab.dataset.trustSelect) selectZone(tab.dataset.trustSelect);
			});
		}
	}

	// 4. Platform status filter.
	const filterBtns = [...document.querySelectorAll('[data-status-filter]')];
	const items = [...document.querySelectorAll('.status-table li[data-kind]')];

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

	// 5. Copy CLI command.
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
