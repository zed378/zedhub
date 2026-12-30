# Landing page

A static page in English (`public/index.html`) and Indonesian (`public/id/index.html`), without scripts and without a build step (ADR-224). It is **not published**. The pages carry `noindex`, and `robots.txt` refuses crawlers.

## Change it

1. Edit both languages in the same change. The tests compare their structure, claims, numbers and links.
2. A new statement needs an entry in [`CLAIMS.md`](CLAIMS.md). The direction is in [`DESIGN.md`](DESIGN.md).
3. Look at it: `npm ci`, then `npm run serve` in this folder, and open `http://127.0.0.1:4187/`.
4. Run `make site-check`. The browsers are those of the console tests (`npx playwright install chromium firefox webkit`).

`npm run social` draws `public/img/social.png` from the diagram of the English page. The console pictures show the real confirmation page of a test controller with an invented device.

## Publish it

The owner decides about each launch. Before that:

- [ ] `README.md` of the repository agrees with the page.
- [ ] The owner approved both texts, the pictures, the domain and the server.
- [ ] Every `NOW` row of `CLAIMS.md` was checked again, and the date and the commit below the status list are those of that check.
- [ ] `make site-check` passed. A screen reader, a real phone and a native Indonesian reader were used, and the record names them.
- [ ] The pages have `canonical`, `hreflang` and Open Graph tags with the real domain. `noindex` is gone, and `robots.txt` allows the page.

Then copy the content of `public/` to a static web server with a name of its own. Do not use the host name of the controller, because the session cookies of the console live there. Do not use the address of the relay, because it needs TCP 443 itself. The server sends the headers of [`headers.example`](headers.example), answers unknown paths with `404.html`, and redirects HTTP to HTTPS. Add `Strict-Transport-Security: max-age=31536000` once HTTPS works. Turn access logs off, or keep them for at most 30 days (`initial value`) and say so in the footer.
