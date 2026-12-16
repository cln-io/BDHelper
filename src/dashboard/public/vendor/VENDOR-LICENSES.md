# Vendored front-end assets

Unmodified copies of the upstream releases listed below, so the dashboard
works on an airgapped network: no CDN, everything same-origin (web fonts below).
One change: the trailing `sourceMappingURL` comments of `bootstrap.css` and
`bootstrap.bundle.js` are removed, because the `.map` files are not shipped (DevTools
would request them on every load and get a 404). `tests/server/source-maps.test.ts` keeps it so.

| File | Project | Version | License |
|------|---------|---------|---------|
| `bootstrap.css`, `bootstrap.bundle.js` | [Bootstrap](https://getbootstrap.com/) (bundle includes Popper) | 5.3.8 | MIT, Copyright 2011-2025 The Bootstrap Authors; Popper: MIT, Copyright 2019 Federico Zivolo |
| `lucide-icons.css` | [Lucide](https://lucide.dev/) icons, subset generated as CSS masks | n/a | ISC, Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT); all other copyright (c) for Lucide are held by Lucide Contributors 2022 |

`lucide-icons.css` embeds every glyph as an SVG `data:` URI in `mask-image`, so
there are no font files; the CSP's `img-src 'self' data:` covers it (CSS image
loads, including masks, are governed by `img-src`). Bootstrap's form-control
chevrons/checkmarks are `data:` SVGs too.

## Web fonts (`fonts/`, used by the `gravityzone` theme)

| File | Project | License |
|------|---------|---------|
| `fonts/Montserrat-{Regular,Medium,SemiBold,Bold}.ttf` | [Montserrat](https://github.com/JulietaUla/Montserrat) | SIL OFL 1.1, Copyright 2011 The Montserrat Project Authors |
| `fonts/IBMPlexSans-{Regular,Medium,Bold}.woff2` | [IBM Plex Sans](https://github.com/IBM/plex) | SIL OFL 1.1, Copyright © 2017 IBM Corp., Reserved Font Name "Plex" |

Unmodified font binaries; the full licence text is in `fonts/OFL.txt`.
`fonts/fonts.css` declares the `@font-face` rules (`font-display: swap`). The
files are served same-origin, so the CSP's `font-src 'self'` covers them.
