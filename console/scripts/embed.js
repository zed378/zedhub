// Copies the finished build to the folder that the controller embeds, together
// with the checksums that it verifies (ADR-215).
import { createHash } from 'node:crypto';
import { cpSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const build = join(root, 'build');
const target = join(root, '..', 'internal', 'controller', 'console', 'dist');
const placeholder = 'placeholder.html';

if (!readdirSync(target).includes(placeholder)) throw new Error(`${target} is not the embed folder`);
for (const name of readdirSync(target)) {
	if (name !== placeholder) rmSync(join(target, name), { recursive: true });
}
cpSync(build, target, { recursive: true });

const sums = {};
for (const entry of readdirSync(build, { recursive: true, withFileTypes: true })) {
	if (!entry.isFile()) continue;
	const file = join(entry.parentPath, entry.name);
	const name = relative(build, file).split(sep).join('/');
	sums[name] = createHash('sha256').update(readFileSync(file)).digest('hex');
}
const sorted = Object.fromEntries(Object.entries(sums).sort(([a], [b]) => (a < b ? -1 : 1)));
writeFileSync(join(target, 'manifest.json'), `${JSON.stringify(sorted, null, '\t')}\n`);
console.log(`Copied ${Object.keys(sorted).length} files for go:embed.`);
