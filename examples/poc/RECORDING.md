# Recording the demo

How the XsScanner demo video is made: one screen recording, about 90 seconds once edited. Nothing
is staged. The scanner runs against acme-shop on 127.0.0.1, and every alert on screen comes from a
real browser loading the shop's real response.

## Before recording

- `pip install -r requirements.txt` in your clone, then a dry run:
  `python examples/poc/run_poc.py --show --pause 2`.
- Terminal maximized, font 18 to 20 pt, and a short prompt so your home folder is not on screen
  (PowerShell: `function prompt { "PS> " }`).
- Notifications off and other windows closed. The tour's windows are guest windows on a throwaway
  profile, so no account, bookmarks or history appear in them.
- OBS Studio: a Display Capture source, 1920x1080 at 30 fps, and the GPU encoder if one is offered.
  Record to MKV, then turn it into an MP4 with File > Remux Recordings.

`--show` puts each browser window on the right 55% of the screen on Windows, so the terminal stays
readable on the left. Each window stays up for `--pause` seconds (default 5), or twice that on the
`/go` page, where you click Continue yourself.

## Shot list

Record shots 2 to 8 in one take. Shot 1 is cut from shot 5 when editing.

| # | On screen | Caption |
|---|---|---|
| 1 | The `/search` alert, from shot 5 | CONFIRMED means a real browser ran it. |
| 2 | Terminal tab 1: `python examples/poc/target.py` | acme-shop: 7 planted reflected-XSS flaws, each with a safe twin. 127.0.0.1 only. |
| 3 | Tab 2: `python -m xsscanner http://127.0.0.1:8602/ --crawl 30`, then Ctrl+C in tab 1 | XsScanner crawls the shop and tests every form and parameter. |
| 4 | Tab 2: `python examples/poc/run_poc.py --show`, until "18/18 claims hold" | The proof of concept scans again, replays each finding in headless Edge, and checks 18 claims. |
| 5 | `/search` alert, then `/search-safe` | Same payload on the safe twin: shown as text. |
| 6 | `/contact`, `/profile`, `/track` and `/review` alerts | A POST form. An input that fires with no click. A JavaScript string. A textarea closed first. |
| 7 | `/go`: click Continue | A `javascript:` link runs when it is clicked. |
| 8 | `/debug`, then its follow-up | Reflected is not confirmed: inside a comment it does not run. Close the comment first and it does. |
| 9 | End card | Building this caught 4 wrong verdicts in the scanner, fixed in the same change. github.com/Wh1teHatUn1c0rn/XsScanner |

Stop the shop in shot 3 so `run_poc.py` can take port 8602. If the port is busy it picks another
one, which works just as well but changes the address bar.

## Editing

- Speed up only waiting time, and label it ("2x").
- Burn the captions in, since many people watch muted. Keep each one up for at least 2 seconds.
- Export 1080p MP4. For the README, a 10 to 15 second clip of shots 5 and 6 is enough.
