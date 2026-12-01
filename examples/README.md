# Examples

All targets here run on your own machine. Never expose the vulnerable labs to a network.

## Demo site (no downloads)

```sh
python examples/demo_site.py
```
```sh
orvexscan http://127.0.0.1:8765/ --authorize 127.0.0.1 --allow-private --probe-files
```

Expected output: [`demo-report.txt`](demo-report.txt). `tests/test_examples.py` compares the two.
The `/.env` file served by the demo contains a fake value.

## OWASP Juice Shop and WebGoat (Docker)

The images are pinned by digest so the results can be reproduced.

```sh
docker run --rm -p 127.0.0.1:3333:3000 bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f
```
```sh
orvexscan http://127.0.0.1:3333/ --authorize 127.0.0.1 --allow-private --probe-files
```
Recorded output: [`juice-shop.txt`](juice-shop.txt).

```sh
docker run --rm -p 127.0.0.1:8080:8080 webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a
```
```sh
orvexscan http://127.0.0.1:8080/WebGoat/login --authorize 127.0.0.1 --allow-private --probe-files
```
Recorded output: [`webgoat.txt`](webgoat.txt). Recorded on 2026-12-01 with version 0.3.0.

These reports cover configuration only. They say nothing about the intentional vulnerabilities inside the labs.
