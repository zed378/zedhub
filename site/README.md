# Landing page and documentation

A static page in English (`public/index.html`) and Indonesian (`public/id/index.html`), and 14 documentation pages in both languages below `/docs/` and `/id/docs/` (ADR-228). There is no build step, and no page loads anything from another site. It is online at <https://zedhub.zedth.my.id> (ADR-226). The pages still carry `noindex`, and `robots.txt` refuses crawlers, because the list below is not complete.

## Change it

1. Edit both languages in the same change. The tests compare their structure, claims, numbers and links.
2. A new statement needs an entry in [`CLAIMS.md`](CLAIMS.md). The direction is in [`DESIGN.md`](DESIGN.md).
3. Look at it: `npm ci`, then `npm run serve` in this folder (it needs Go), and open `http://127.0.0.1:4187/`.
4. Run `make site-check`. The browsers are those of the console tests (`npx playwright install chromium firefox webkit`).

`npm run social` draws `public/img/social.png` from the diagram of the English page. The console pictures show the real confirmation page of a test controller with an invented device.

## Change the documentation

A page is a fragment in `docs/en/` and one with the same name in `docs/id/`. `docs.go` puts both into the frame of `docs/layout.html`, builds the sidebar from the list `docGroups`, and makes the search index.

- The first line names the document that the page rests on. Then come the title, the lead and the sections, each with an `id`.
- The source code decides what a page says, not the specification, which can be ahead of it.
- Both languages keep the same sections, commands, links and numbers. `go test ./site` compares them, follows every link, and looks up every option, setting and route in the source.
- The commands of the quickstart are those of [`test/packages/install/pair.sh`](../test/packages/install/pair.sh). Change both together.

## Publish it

The owner decides about each launch. Before that:

- [x] `README.md` of the repository agrees with the page.
- [x] The owner named the domain and the host.
- [ ] The owner approved both texts and the pictures.
- [x] Every `NOW` row of `CLAIMS.md` was checked again, and the date and the commit below the status list are those of that check.
- [x] `make site-check` passed.
- [ ] A screen reader, a real phone and a native Indonesian reader were used, and the record names them.
- [x] The pages have `canonical`, `hreflang` and Open Graph tags with the real domain.
- [ ] `noindex` is gone, and `robots.txt` allows the page.

## Serve it

`site/main.go` holds the pages in one program. It answers on loopback only, sends the headers of [`headers.example`](headers.example), answers unknown paths with `404.html` and writes no access log. A proxy in front ends TLS and must redirect HTTP to HTTPS.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o zedhub-site ./site
sudo install -o root -g root -m 0755 zedhub-site /usr/local/bin/zedhub-site
sudo install -o root -g root -m 0644 deploy/systemd/zedhub-site.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now zedhub-site.service
```

The unit listens on `127.0.0.1:11111`. For a new version, replace the program and restart the service.

Do not use the host name of the controller, because the session cookies of the console live there. Do not use the address of the relay, because it needs TCP 443 itself.
