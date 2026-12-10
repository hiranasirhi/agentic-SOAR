# Logo assets

The PROTEGO logo is the supplied circular badge: a shield with "PROTEGO" and the words "PROTECT • DETECT • RESPOND", in navy and teal. It is used exactly as supplied. Its pixels, colours and proportions are not changed anywhere.

| Item | Location |
|---|---|
| The only logo file | `services/dashboard_api/static/brand/protego-logo.png`, a byte-identical copy of the supplied image (SHA-256 checked when it was added) |
| Served at | `/static/brand/protego-logo.png` |
| One React component | `services/dashboard_api/frontend/src/ui/Logo.jsx` (`LOGO_SRC`, `<Logo size label />`) |

Where it appears:

| Place | Size |
|---|---|
| Browser tab icon, Apple touch icon, `og:image` (`static/index.html`) | the PNG itself |
| Dashboard sidebar (`app/Shell.jsx`) | 34 px |
| Loading screen (`main.jsx`) | 72 px |
| Sign-in and sign-up card (`site/Auth.jsx`) | 56 px, labelled "PROTEGO home" |
| Website navigation and footer (`site/Landing.jsx`) | 32 px / 30 px |
| PDF incident report header (`report.py`, `LOGO_PATH`) | 13 mm, on a white disc; replaces the earlier hand-drawn shield |

**Presentation.** The badge has a transparent background, and its navy artwork has little contrast on the dark theme. The `<img>` therefore sits on a white circular plate (`.logo-plate` in `static/app.css`). The plate is CSS around the image; the image itself is unchanged. Width and height are always equal, so the badge is never stretched.

**To replace the logo:** overwrite `static/brand/protego-logo.png` with the new square image (at least 512 × 512 px), then rebuild `dashboard-api`. No code changes are needed. The old `static/logo.svg` has been removed.

