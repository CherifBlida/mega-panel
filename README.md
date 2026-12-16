# Mega panel

Phone page for the Mega accounts. It shows every account with its storage and
checks, and starts jobs (check, send between accounts, Link → Mega, tidy, audit,
Drive → Mega) in the private `automation` repo through the GitHub API.

This repo holds only the page: no accounts, passwords or data. Everything it
shows is read with your token from `automation/mega-transfer/panel-data/`.

| File | What it is |
|---|---|
| `index.html` | the whole page |
| `nacl-fast.min.js` | TweetNaCl 1.0.3 (public domain) |
| `sealbox.js` | sealed-box encryption GitHub requires for secrets |

Source of truth: `automation/mega-panel-ui/`; copy changes here.

## Open it
Settings → Pages → Build and deployment → Source: *Deploy from a branch*,
branch `main`, folder `/ (root)`. The page is then at
`https://cherifblida.github.io/mega-panel/`. On the phone, add it to the home
screen.

In the page's Settings, paste a fine-grained token limited to the `automation`
repo with Actions read/write, Secrets read/write and Contents read-only.
