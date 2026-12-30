(() => {
	const root = document.documentElement;
	const lang = root.lang === 'id' ? 'id' : 'en';

	// 1. Theme toggle.
	const themeBtn = document.querySelector('[data-theme-toggle]');
	const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

	const applyTheme = (theme) => {
		root.dataset.theme = theme;
		if (themeBtn) {
			const isDark = theme === 'dark';
			themeBtn.setAttribute('aria-pressed', String(isDark));
			const label = isDark ? themeBtn.dataset.labelLight : themeBtn.dataset.labelDark;
			if (label) themeBtn.textContent = label;
		}
	};

	applyTheme(darkQuery.matches ? 'dark' : 'light');
	if (themeBtn) {
		themeBtn.addEventListener('click', () => {
			applyTheme(root.dataset.theme === 'dark' ? 'light' : 'dark');
		});
	}

	// 2. Mobile sidebar drawer.
	const sidebarBtn = document.querySelector('[data-sidebar-toggle]');
	const sidebar = document.querySelector('[data-sidebar]');
	if (sidebarBtn && sidebar) {
		const closeSidebar = () => {
			sidebar.classList.remove('is-open');
			sidebarBtn.setAttribute('aria-expanded', 'false');
		};
		sidebarBtn.addEventListener('click', () => {
			const open = sidebar.classList.toggle('is-open');
			sidebarBtn.setAttribute('aria-expanded', String(open));
		});
		document.addEventListener('keydown', (e) => {
			if (e.key === 'Escape' && sidebar.classList.contains('is-open')) {
				closeSidebar();
				sidebarBtn.focus();
			}
		});
	}

	// 3. Auto-build right-hand Table of Contents from article headings.
	const tocList = document.querySelector('[data-toc]');
	const article = document.querySelector('.doc-article');
	if (tocList && article) {
		const headings = [...article.querySelectorAll('h2[id], h3[id]')];
		for (const h of headings) {
			const li = document.createElement('li');
			if (h.tagName === 'H3') li.className = 'toc-sub';
			const a = document.createElement('a');
			a.href = `#${h.id}`;
			a.textContent = h.textContent;
			li.appendChild(a);
			tocList.appendChild(li);
		}

		if ('IntersectionObserver' in window && headings.length > 0) {
			const tocLinks = [...tocList.querySelectorAll('a')];
			const io = new IntersectionObserver(
				(entries) => {
					for (const entry of entries) {
						if (!entry.isIntersecting) continue;
						const target = `#${entry.target.id}`;
						for (const link of tocLinks) {
							if (link.getAttribute('href') === target) link.setAttribute('aria-current', 'location');
							else link.removeAttribute('aria-current');
						}
					}
				},
				{ rootMargin: '-20% 0px -70% 0px' }
			);
			for (const h of headings) io.observe(h);
		}
	}

	// 4. Copy buttons on code blocks.
	for (const btn of document.querySelectorAll('[data-copy-code]')) {
		btn.addEventListener('click', async () => {
			const pre = btn.closest('.code-block')?.querySelector('pre');
			const text = pre?.textContent?.trim();
			if (!text) return;
			const original = btn.dataset.labelDefault ?? btn.textContent;
			btn.dataset.labelDefault = original ?? '';
			try {
				await navigator.clipboard?.writeText(text);
				btn.textContent = btn.dataset.labelCopied ?? 'Copied';
				btn.dataset.copied = 'true';
			} catch {
				btn.textContent = original;
			}
			window.setTimeout(() => {
				btn.textContent = original;
				delete btn.dataset.copied;
			}, 1600);
		});
	}

	// 5. Client-side full-text docs search (EN & ID).
	const base = lang === 'id' ? '/id/docs/' : '/docs/';
	const index =
		lang === 'id'
			? [
					{ title: 'Ringkasan Dokumentasi', url: `${base}`, desc: 'Peta bagian dokumentasi, status lab, dan cara memulai.' },
					{ title: 'Mulai Cepat (Quickstart)', url: `${base}quickstart/`, desc: 'Bangun biner dari sumber, daftarkan perangkat, dan uji koneksi.' },
					{ title: 'Arsitektur & Konsep', url: `${base}concepts/`, desc: 'Controller, relay ciphertext, agen zerohubd, NAT traversal, dan DNS.' },
					{ title: 'Referensi CLI & Konsol', url: `${base}cli/`, desc: 'Perintah zedhub up, status, netcheck, ping, exit, metrics, dan konsol web.' },
					{ title: 'REST API & Kebijakan ACL', url: `${base}api/`, desc: 'REST API pengelolaan, token API terbatas, RBAC, dan aturan default-deny.' },
					{ title: 'Model Keamanan & Batasan', url: `${base}security/`, desc: 'Kunci privat lokal, batas kepercayaan, dan katalog uji AB-01..AB-25.' }
				]
			: [
					{ title: 'Documentation Overview', url: `${base}`, desc: 'How the docs are organized, current lab status, and repository map.' },
					{ title: 'Quickstart', url: `${base}quickstart/`, desc: 'Build binaries from source, enroll a Linux device, and check reachability.' },
					{ title: 'Architecture & Concepts', url: `${base}concepts/`, desc: 'Controller, ciphertext relay, zerohubd agent, NAT traversal, and DNS.' },
					{ title: 'CLI & Console Reference', url: `${base}cli/`, desc: 'zedhub up, status, netcheck, ping, exit, metrics, and embedded web console.' },
					{ title: 'Management API & ACL Policy', url: `${base}api/`, desc: 'REST API endpoints, scoped API tokens, RBAC roles, and default-deny ACLs.' },
					{ title: 'Security Model & Boundaries', url: `${base}security/`, desc: 'Local private keys, trust boundaries, and AB-01..AB-25 abuse catalog.' }
				];

	const searchInput = document.querySelector('[data-doc-search]');
	const searchResults = document.querySelector('[data-doc-results]');
	if (searchInput && searchResults) {
		const renderResults = (q) => {
			const term = q.trim().toLowerCase();
			if (!term) {
				searchResults.hidden = true;
				searchResults.innerHTML = '';
				return;
			}
			const matches = index.filter((item) => item.title.toLowerCase().includes(term) || item.desc.toLowerCase().includes(term));
			searchResults.innerHTML = '';
			if (matches.length === 0) {
				const p = document.createElement('p');
				p.className = 'search-empty';
				p.textContent = lang === 'id' ? 'Tidak ada halaman yang cocok.' : 'No matching documentation pages.';
				searchResults.appendChild(p);
			} else {
				for (const m of matches) {
					const a = document.createElement('a');
					a.href = m.url;
					const strong = document.createElement('strong');
					strong.textContent = m.title;
					const span = document.createElement('span');
					span.textContent = m.desc;
					a.append(strong, span);
					searchResults.appendChild(a);
				}
			}
			searchResults.hidden = false;
		};

		searchInput.addEventListener('input', (e) => renderResults(e.target.value));
		searchInput.addEventListener('focus', (e) => renderResults(e.target.value));
		document.addEventListener('click', (e) => {
			if (!searchInput.contains(e.target) && !searchResults.contains(e.target)) {
				searchResults.hidden = true;
			}
		});
		document.addEventListener('keydown', (e) => {
			if (e.key === '/' && document.activeElement?.tagName !== 'INPUT') {
				e.preventDefault();
				searchInput.focus();
			} else if (e.key === 'Escape' && !searchResults.hidden) {
				searchResults.hidden = true;
				searchInput.blur();
			}
		});
	}
})();
