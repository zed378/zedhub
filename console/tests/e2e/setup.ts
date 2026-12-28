import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

/** Builds the test controller once, with the console of the last `make console`. */
export default function setup(): void {
	const root = fileURLToPath(new URL('../../..', import.meta.url));
	const env = { ...process.env, ZEDHUB_REQUIRE_CONSOLE: '1' };
	execFileSync('go', ['test', '-count=1', '-run', 'TestEmbeddedBuild', './internal/controller/console'], { cwd: root, env });
	execFileSync('go', ['build', '-o', binary(root), './test/console/server'], { cwd: root });
}

export function binary(root: string): string {
	return `${root}console/test-results/server${process.platform === 'win32' ? '.exe' : ''}`;
}
