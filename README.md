# Pocket Shield lists

Two public lists that the Pocket Shield Android app downloads once a day
and checks **on the phone**: known phishing hosts, and phone numbers
reported for fraud or unwanted calls.

## Phishing host list

A compact list of known phishing hosts, rebuilt every day. The
Pocket Shield Android
app downloads it once a day and checks the links in incoming messages
against it **on the phone**: the app never sends links, messages or any
other user data anywhere.

Download: <https://github.com/Ingeniare-Technologies/ingeniare-pocket-shield-data/releases/download/list/phishing-hosts-v1.bin>

### What is in the file

No host names: only the first 40 bits of the SHA-256 of each host, sorted
and Golomb-Rice coded (about 3 bytes per host, around 1.1 MB in total). The
exact format is described at the top of
[`build_phishing_list.py`](build_phishing_list.py).

Hosts of big sites, shared services and link shorteners are never listed,
because a host name alone cannot tell a phishing page there from a
legitimate one. IP addresses are left out too; the app flags those by rule.

## Reported phone numbers

Download: <https://github.com/Ingeniare-Technologies/ingeniare-pocket-shield-data/releases/download/list/call-numbers-v1.bin>

Pocket Shield's call filter compares the number of an incoming call with
this list on the phone and shows a warning when it is listed. It never
blocks a listed number, and no number or call ever leaves the phone.

The list holds phone numbers in two groups, "fraud" and "spam", as sorted
integers in a compact binary format described at the top of
[`build_call_number_list.py`](build_call_number_list.py).

It is built from the complaints that consumers file with the US Federal
Trade Commission's Do Not Call registry. **The FTC does not verify those
complaints, and callers can forge the number they show**, so being listed
does not prove that the owner of a number did anything wrong. A number is
only listed when, in the last 45 days, it has at least 4 complaints from at
least 2 different area codes. It counts as "fraud" when at least half of
its complaints are about impersonation, prizes or fake technical support,
and as "spam" otherwise. Numbers drop out by themselves when the
complaints stop.

The list also includes numbers that Pocket Shield users chose to report
anonymously from the app. Such a number is only listed when several
independent installations, on different networks, marked it as fraud or
unwanted sales, and it is dropped when other users mark it as trusted.

To report a number that should not be listed, open an issue here or write
to the contact address on the app's Google Play page. Removals are recorded
in [`call_number_overrides.txt`](call_number_overrides.txt).

## Sources and licenses

| Source | License |
| --- | --- |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), active domains | MIT License, see [`licenses/Phishing.Database-LICENSE.txt`](licenses/Phishing.Database-LICENSE.txt) |
| [PhishTank](https://phishtank.org/), verified online phish (when reachable) | Free, commercial use allowed per the [PhishTank FAQ](https://phishtank.org/faq.php) |
| Anonymous reports from Pocket Shield users | Collected by Ingeniare Technologies with the users' consent |
| [FTC Do Not Call reported calls data](https://www.ftc.gov/policy-notices/open-government/data-sets/do-not-call-data) | Work of the US Government, public domain. The FTC does not endorse this project. |

Thanks to the maintainers and contributors of these projects.

The build scripts in this repository are published under the MIT License
([`LICENSE`](LICENSE)).

## How it is built

[`.github/workflows/build-list.yml`](.github/workflows/build-list.yml) runs
`build_phishing_list.py` and `build_call_number_list.py` every day,
publishes both files as assets of the `list` release and writes the result
to [`STATUS.md`](STATUS.md). A build fails, and the previous list stays
published, if its source returns too little data.

To report a host that should not be listed, open an issue here.
