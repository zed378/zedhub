import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

// Serves public/ on loopback with the headers of headers.example, so that the
// tests see the page as a visitor would.
const root = fileURLToPath(new URL('../public', import.meta.url));
const headers = readFileSync(new URL('../headers.example', import.meta.url), 'utf8')
	.split('\n')
	.filter((l) => l.includes(':'))
	.map((l): [string, string] => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]);
const types: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.txt': 'text/plain; charset=utf-8' };

const port = Number(process.env.SITE_PORT ?? 4187);
createServer((req, res) => {
	for (const [name, value] of headers) res.setHeader(name, value);
	const path = new URL(req.url ?? '/', 'http://localhost').pathname;
	if (path === '/favicon.ico') return void res.writeHead(204).end();
	let file = join(root, normalize(path));
	if (file.startsWith(root) && existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');
	const found = file.startsWith(root) && existsSync(file);
	if (!found) file = join(root, '404.html');
	res.writeHead(found ? 200 : 404, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' });
	createReadStream(file).pipe(res);
}).listen(port, '127.0.0.1', () => console.log(`http://127.0.0.1:${port}/`));
