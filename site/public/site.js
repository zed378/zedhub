// Every text is in the page. Without this file the page shows all explanations at once.
document.documentElement.classList.add('js');

const all = (selector, within = document) => [...within.querySelectorAll(selector)];
const calm = window.matchMedia('(prefers-reduced-motion: reduce)');

const menuButton = document.querySelector('[data-menu]');
const menu = document.querySelector('#menu');
const openMenu = (open) => {
	menu.classList.toggle('open', open);
	menuButton.setAttribute('aria-expanded', String(open));
};
menuButton.hidden = false;
menuButton.addEventListener('click', () => openMenu(!menu.classList.contains('open')));
menu.addEventListener('click', (event) => event.target.closest('a') && openMenu(false));
document.addEventListener('keydown', (event) => {
	if (event.key !== 'Escape' || !menu.classList.contains('open')) return;
	openMenu(false);
	menuButton.focus();
});

const topology = document.querySelector('[data-topology]');
const showPath = (path) => {
	topology.dataset.path = path;
	for (const button of all('[data-show]', topology)) button.setAttribute('aria-pressed', String(button.dataset.show === path));
	for (const text of all('[data-when]', topology)) text.hidden = text.dataset.when !== path;
};
let running = [];
/** One packet takes the relay. When the routers allow it, the next one goes direct. */
const send = (path) => {
	for (const animation of running) animation.cancel();
	running = [];
	if (calm.matches) return;
	const travel = (route, delay) => {
		for (const line of all(`[data-route="${route}"]`, topology))
			running.push(line.animate([{ opacity: 1, strokeDashoffset: 0 }, { opacity: 1, strokeDashoffset: -97.5 }], { duration: 1300, delay, easing: 'ease-in-out' }));
	};
	travel('relay', 0);
	if (path === 'direct') travel('direct', 1400);
};
document.querySelector('[data-switch]').hidden = false;
showPath('direct');
for (const button of all('[data-show]', topology))
	button.addEventListener('click', () => {
		showPath(button.dataset.show);
		send(button.dataset.show);
	});

/** Tells `mark` which of the elements crosses the middle of the window. */
const follow = (elements, mark) => {
	const watcher = new IntersectionObserver((entries) => entries.filter((e) => e.isIntersecting).forEach((e) => mark(e.target)), { rootMargin: '-45% 0px -54% 0px' });
	for (const element of elements) watcher.observe(element);
};
const light = (selector, key) => (target) => {
	for (const part of all(selector)) part.classList.toggle('now', part.dataset[key] === target.dataset[key]);
};
follow(all('.steps [data-step]'), light('[data-sequence] [data-step]', 'step'));
follow(all('.trust-list [data-zone]'), light('[data-zones] [data-zone]', 'zone'));

const places = all('.menu nav a[href^="#"]');
follow(all('main > section'), (section) => {
	for (const link of places) {
		if (link.hash === `#${section.id}`) link.setAttribute('aria-current', 'location');
		else link.removeAttribute('aria-current');
	}
});

const matrix = document.querySelector('[data-matrix]');
const panel = document.querySelector('[data-why-panel]');
const title = panel.querySelector('[data-pair]');
const columns = all('thead th', matrix).map((th) => th.textContent);
const cells = all('tbody tr', matrix).map((row) =>
	all('td', row).map((td, c) => {
		const button = document.createElement('button');
		const pair = `${row.querySelector('th').textContent} + ${columns[c]}`;
		button.type = 'button';
		button.tabIndex = -1;
		button.textContent = td.textContent;
		button.setAttribute('aria-label', `${pair}: ${td.textContent}`);
		button.setAttribute('aria-pressed', 'false');
		button.addEventListener('click', () => choose(button, pair, td.dataset.why));
		td.replaceChildren(button);
		return button;
	})
);
const explain = (why) => {
	for (const text of all('[data-for]', panel)) text.hidden = text.dataset.for !== why;
};
function choose(button, pair, why) {
	for (const other of cells.flat()) {
		other.setAttribute('aria-pressed', String(other === button));
		other.tabIndex = other === button ? 0 : -1;
	}
	title.textContent = pair;
	explain(why);
}
// Symmetric with CGNAT, a pair that needs the relay.
cells[3][4].click();
// The arrow keys move within the table, so that it is one stop for the Tab key and not 25.
matrix.addEventListener('keydown', (event) => {
	const step = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] }[event.key];
	const row = cells.findIndex((r) => r.includes(event.target));
	if (!step || row < 0) return;
	event.preventDefault();
	const next = cells[row + step[0]]?.[cells[row].indexOf(event.target) + step[1]];
	if (!next) return;
	event.target.tabIndex = -1;
	next.tabIndex = 0;
	next.focus();
});
