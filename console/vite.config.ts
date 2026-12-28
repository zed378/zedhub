import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

/**
 * SvelteKit hides its page announcer with a style attribute, which the content
 * security policy of the controller blocks. The rules are in app.css instead.
 */
function announcerWithoutInlineStyle(): Plugin {
	const style = /(id="svelte-announcer"[^>]*?)\s+style="[^"]*"/;
	return {
		name: 'zedhub-announcer',
		enforce: 'pre',
		transform: {
			filter: { id: /@sveltejs[\\/]kit[\\/].*[\\/]root\.svelte$/ },
			handler(code) {
				if (!style.test(code)) throw new Error('SvelteKit changed its announcer. Check the content security policy.');
				return { code: code.replace(style, '$1'), map: null };
			}
		}
	};
}

export default defineConfig({
	plugins: [
		announcerWithoutInlineStyle(),
		sveltekit({
			compilerOptions: { runes: true },
			adapter: adapter({ fallback: 'index.html' }),
			// The controller serves the console at its root and only there.
			paths: { relative: false },
			serviceWorker: { register: false },
			// A fixed name keeps two builds of the same source equal. No polling:
			// requests in the background would keep a session alive (ADR-215).
			version: { name: process.env.ZEDHUB_VERSION ?? 'dev', pollInterval: 0 }
		})
	],
	test: {
		include: ['src/**/*.test.ts'],
		environment: 'node',
		// Svelte state in plain modules needs the browser build of Svelte.
		server: { deps: { inline: [/svelte/] } }
	},
	resolve: process.env.VITEST ? { conditions: ['browser'] } : {}
});
