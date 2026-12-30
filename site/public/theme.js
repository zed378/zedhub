// Loaded before the page is drawn, so that a chosen theme does not flash.
(() => {
	const root = document.documentElement;
	const system = window.matchMedia('(prefers-color-scheme: dark)');
	const stored = () => {
		try {
			return localStorage.getItem('theme');
		} catch {
			return null; // storage is blocked
		}
	};
	const show = () => {
		const choice = stored() ?? root.dataset.chosen;
		const theme = choice === 'dark' || choice === 'light' ? choice : system.matches ? 'dark' : 'light';
		root.dataset.theme = theme;
		for (const button of document.querySelectorAll('[data-theme-toggle]')) {
			button.hidden = false;
			button.setAttribute('aria-pressed', String(theme === 'dark'));
			button.textContent = theme === 'dark' ? button.dataset.labelLight : button.dataset.labelDark;
		}
		// A picture follows the system by itself, but not the button.
		for (const source of document.querySelectorAll('picture source[data-dark]')) source.media = theme === 'dark' ? 'all' : 'not all';
	};
	show();
	system.addEventListener('change', show);
	document.addEventListener('DOMContentLoaded', () => {
		show();
		for (const button of document.querySelectorAll('[data-theme-toggle]'))
			button.addEventListener('click', () => {
				const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
				root.dataset.chosen = next;
				try {
					localStorage.setItem('theme', next);
				} catch {
					// The choice then lasts for this page only.
				}
				show();
			});
	});
})();
