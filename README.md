# Pocket Shield phishing host list

A compact list of known phishing hosts, rebuilt every day. The
Pocket Shield Android
app downloads it once a day and checks the links in incoming messages
against it **on the phone**: the app never sends links, messages or any
other user data anywhere.

Download: <https://github.com/Ingeniare-Technologies/ingeniare-pocket-shield-data/releases/download/list/phishing-hosts-v1.bin>

## What is in the file

No host names: only the first 40 bits of the SHA-256 of each host, sorted
and Golomb-Rice coded (about 3 bytes per host, around 1.1 MB in total). The
exact format is described at the top of
[`build_phishing_list.py`](build_phishing_list.py).

Hosts of big sites, shared services and link shorteners are never listed,
because a host name alone cannot tell a phishing page there from a
legitimate one. IP addresses are left out too; the app flags those by rule.

## Sources and licenses

| Source | License |
| --- | --- |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), active domains | MIT License, see [`licenses/Phishing.Database-LICENSE.txt`](licenses/Phishing.Database-LICENSE.txt) |
| [PhishTank](https://phishtank.org/), verified online phish (when reachable) | Free, commercial use allowed per the [PhishTank FAQ](https://phishtank.org/faq.php) |

Thanks to the maintainers and contributors of both projects.

The build script in this repository is published under the MIT License
([`LICENSE`](LICENSE)).

## How it is built

[`.github/workflows/build-list.yml`](.github/workflows/build-list.yml) runs
`build_phishing_list.py` every day, publishes the file as an asset of the
`list` release and writes the result to [`STATUS.md`](STATUS.md). The build
fails, and the previous list stays published, if a source returns too few
hosts.

To report a host that should not be listed, open an issue here.
