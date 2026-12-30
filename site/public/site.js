function setupMenu() {
	const button = document.querySelector('[data-menu]');
	const menu = document.getElementById('menu');
	const preferences = document.querySelector('[data-preferences]');
	const expanded = () => button.getAttribute('aria-expanded') === 'true';
	const expand = (open) => button.setAttribute('aria-expanded', String(open));

	button.hidden = false;
	button.addEventListener('click', () => expand(!expanded()));
	menu.addEventListener('click', (event) => {
		if (event.target.closest('a')) expand(false);
	});
	document.addEventListener('keydown', (event) => {
		if (event.key !== 'Escape' || !expanded()) return;
		expand(false);
		button.focus();
	});

	preferences.hidden = false;
	preferences.addEventListener('click', (event) => {
		event.preventDefault();
		expand(button.getClientRects().length > 0);
		menu.querySelector('[data-theme-toggle]').focus();
	});
}

function topology() {
	const model = document.querySelector('[data-topology]');
	const buttons = model.querySelectorAll('[data-show]');
	const readings = model.querySelectorAll('[data-when]');
	const reduce = matchMedia('(prefers-reduced-motion: reduce)');
	const stop = () => {
		for (const effect of model.getAnimations({ subtree: true })) effect.cancel();
	};
	function select(path) {
		model.dataset.path = path;
		for (const button of buttons) button.setAttribute('aria-pressed', String(button.dataset.show === path));
		for (const reading of readings) reading.hidden = reading.dataset.when !== path;
	}
	function trace(path) {
		stop();
		if (reduce.matches) return;
		const plate = [...model.querySelectorAll('.plate')].find((svg) => svg.getClientRects().length);
		if (!plate) return;
		const packet = plate.querySelector(`[data-route="${path}"]`);
		const duration = 1150;
		// All traces have pathLength 100. The four-unit dash ends at the far socket.
		packet.animate({ strokeDashoffset: ['0px', '-96px'] }, { duration, easing: 'ease-in-out' });
		packet.animate({ opacity: [0, 1, 1, 0], offset: [0, .12, .88, 1] }, { duration });
	}
	select(model.dataset.path);
	model.querySelector('[data-switch]').hidden = false;
	reduce.addEventListener('change', stop);
	for (const button of buttons) {
		button.addEventListener('click', () => {
			select(button.dataset.show);
			trace(button.dataset.show);
		});
	}
}

function labResults() {
	const table = document.querySelector('[data-matrix]');
	const title = document.querySelector('[data-pair]');
	const reasons = document.querySelectorAll('[data-why-panel] [data-for]');
	const columns = [...table.querySelectorAll('thead .router')].map((name) => name.textContent);
	let selected;

	function choose(button, pair, reason) {
		if (button === selected) return;
		if (selected) {
			selected.tabIndex = -1;
			selected.setAttribute('aria-pressed', 'false');
		}
		selected = button;
		button.tabIndex = 0;
		button.setAttribute('aria-pressed', 'true');
		title.textContent = pair;
		for (const text of reasons) text.hidden = text.dataset.for !== reason;
	}

	const rows = [...table.tBodies[0].rows].map((row) => {
		const name = row.querySelector('.router').textContent;
		return [...row.querySelectorAll('td')].map((cell, column) => {
			const pair = `${name} + ${columns[column]}`;
			const button = document.createElement('button');
			button.type = 'button';
			button.tabIndex = -1;
			button.setAttribute('aria-pressed', 'false');
			button.setAttribute('aria-controls', 'pair-explanation');
			button.setAttribute('aria-label', `${pair}: ${cell.textContent}`);
			button.append(...cell.childNodes);
			cell.append(button);
			const show = () => choose(button, pair, cell.dataset.why);
			button.addEventListener('focus', show);
			button.addEventListener('click', () => {
				button.focus({ preventScroll: true });
				show();
			});
			button.addEventListener('pointermove', (event) => {
				if (event.pointerType === 'mouse' && !table.querySelector(':focus-visible')) show();
			});
			if (name === 'Symmetric' && columns[column] === 'CGNAT') show();
			return button;
		});
	});

	// The link before the table sits lower on wide screens. Firefox then leaves the top of the table off screen.
	const region = table.closest('.scroll');
	region.addEventListener('focus', () => {
		if (region.matches(':focus-visible')) region.scrollIntoView({ block: 'nearest' });
	});

	document.getElementById('matrix-keys').hidden = false;
	table.setAttribute('aria-describedby', 'matrix-keys');
	const steps = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] };
	table.addEventListener('keydown', (event) => {
		const step = steps[event.key];
		if (!step) return;
		event.preventDefault();
		const cell = event.target.closest('td');
		const row = cell.parentElement.sectionRowIndex;
		rows[row + step[0]]?.[cell.cellIndex - 1 + step[1]]?.focus();
	});
}

function readingPosition() {
	const links = document.querySelectorAll('.menu nav a[href^="#"]');
	const steps = document.querySelectorAll('[data-step]');
	const zones = document.querySelectorAll('[data-zone]');
	const targets = document.querySelectorAll('main > section, .steps li, .register article');
	let observer;
	function mark(entries) {
		for (const { target, isIntersecting } of entries) {
			if (!isIntersecting) continue;
			if (target.dataset.step) {
				for (const step of steps) step.classList.toggle('now', step.dataset.step === target.dataset.step);
			} else if (target.dataset.zone) {
				for (const zone of zones) zone.classList.toggle('now', zone.dataset.zone === target.dataset.zone);
			} else {
				for (const link of links) {
					if (link.hash === `#${target.id}`) link.setAttribute('aria-current', 'location');
					else link.removeAttribute('aria-current');
				}
			}
		}
	}
	function observe() {
		observer?.disconnect();
		const height = document.documentElement.clientHeight;
		const middle = Math.floor(height / 2);
		observer = new IntersectionObserver(mark, { rootMargin: `${-middle}px 0px ${middle + 1 - height}px` });
		for (const target of targets) observer.observe(target);
	}
	observe();
	window.addEventListener('resize', observe);
}

setupMenu();
topology();
labResults();
readingPosition();
