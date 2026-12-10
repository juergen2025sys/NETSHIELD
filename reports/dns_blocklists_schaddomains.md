# NETSHIELD – DNS-Blocklisten (Suche nach Schad-Domains)

Stand: **2026-12-10 20:03 UTC**

**Suchmodus Schad-Domains:** 20 zufaellige Domains (aus 239, die in mindestens zwei eigenen Listen stehen) auf GitHub gesucht. 176 Repos enthalten mindestens eine davon, 40 frische Repos wurden geprueft. 🔎 = wie viele der gesuchten Domains im Repo stehen.

Es werden nur Listen angezeigt, deren **konkrete Listen-Datei in den letzten 7 Tagen aktualisiert wurde**. Eine frische README oder irgendein anderer Repository-Commit reicht nicht.

**Wichtig:** Der Workflow aktiviert keine Liste automatisch. Er erstellt nur einen Fundbericht mit Raw-Links.

## 💡 Tipp: Diese Listen einbauen

- 🛡️ **stamparm/trails** / `malicious/ek_landupdate808.txt` - Sicherheit, 1.021 neue Domains, 0 beliebte  
  `https://raw.githubusercontent.com/stamparm/trails/main/malicious/ek_landupdate808.txt`

**Vielleicht - erst pruefen:**

- 🦠 urldate/active-blocklists / `docs/data/malware/c010.txt` - ⚠️ pruefen: 3 beliebte Domain(s) - betway.com, betweendigital.com, bidtheatre.com
- 🦠 urldate/active-blocklists / `docs/data/malware/c030.txt` - ⚠️ pruefen: 2 beliebte Domain(s) - jungleheart.com, justpremium.com
- 🦠 urldate/active-blocklists / `docs/data/malware/c061.txt` - ⚠️ pruefen: 4 beliebte Domain(s) - yomeno.xyz, zapto.org, zoneedit.com
- 🛡️ 0xDanielLopez/TweetFeed / `2022/202202/20220208.csv` - ❔ nicht voll pruefbar (zu gross/nicht ladbar)
- 🛡️ 0xDanielLopez/TweetFeed / `2022/202205/20220509.csv` - ❔ nicht voll pruefbar (zu gross/nicht ladbar)
- 🛡️ 0xDanielLopez/TweetFeed / `2026/202605/20260506.csv` - ❔ nicht voll pruefbar (zu gross/nicht ladbar)
- 🛡️ 0xDanielLopez/TweetFeed / `2026/202606/20260613.csv` - ❔ nicht voll pruefbar (zu gross/nicht ladbar)
- 🛡️ proofsoc/IoCs / `PROOF_SOC-MaliciousSHA256.txt` - ❔ nicht voll pruefbar (zu gross/nicht ladbar)

## Alle Funde

| # | Tipp | Kategorie | Liste | Eintraege | Gesperrt | Neu | Beliebte Domains |
|---:|---|---|---|---:|---:|---:|---|
| 1 | ✅ einbauen | 🛡️ Sicherheit | [stamparm/trails](https://github.com/stamparm/trails)<br>[ek_landupdate808.txt](https://raw.githubusercontent.com/stamparm/trails/main/malicious/ek_landupdate808.txt) · 1.8 d · 🔎 5 | 1.954 | 48 % | 1.021 | 0 ✅ |
| 2 | ⚠️ pruefen | 🦠 Malware/C2 | [urldate/active-blocklists](https://github.com/urldate/active-blocklists)<br>[c010.txt](https://raw.githubusercontent.com/urldate/active-blocklists/main/docs/data/malware/c010.txt) · 1.9 d · 🔎 3 | 20.000 | 45 % | 11.019 | ⚠️ 3: betway.com, betweendigital.com |
| 3 | ⚠️ pruefen | 🦠 Malware/C2 | [urldate/active-blocklists](https://github.com/urldate/active-blocklists)<br>[c030.txt](https://raw.githubusercontent.com/urldate/active-blocklists/main/docs/data/malware/c030.txt) · 1.9 d · 🔎 3 | 20.000 | 44 % | 11.192 | ⚠️ 2: jungleheart.com, justpremium.com |
| 4 | ⚠️ pruefen | 🦠 Malware/C2 | [urldate/active-blocklists](https://github.com/urldate/active-blocklists)<br>[c061.txt](https://raw.githubusercontent.com/urldate/active-blocklists/main/docs/data/malware/c061.txt) · 1.9 d · 🔎 3 | 20.000 | 41 % | 11.874 | ⚠️ 4: yomeno.xyz, zapto.org |
| 5 | ➖ kaum Neues | 🛡️ Sicherheit | [proofsoc/IoCs](https://github.com/proofsoc/IoCs)<br>[PROOF_SOC-MaliciousDomain.txt](https://raw.githubusercontent.com/proofsoc/IoCs/main/PROOF_SOC-MaliciousDomain.txt) · 0.0 d · 🔎 2 | 657 | 82 % | 118 | 0 ✅ |
| 6 | ➖ kaum Neues | 🎣 Phishing/Betrug | [mtheofy/gr-blocklist](https://github.com/mtheofy/gr-blocklist)<br>[gr-blocklist.txt](https://raw.githubusercontent.com/mtheofy/gr-blocklist/main/domains/gr-blocklist.txt) · 0.2 d · 🔎 2 | 380 | 16 % | 321 | ⚠️ 1: eu.cc |
| 7 | ❌ nein | 📢 Werbung/Tracker | [aptwatcher/aptwatch](https://github.com/aptwatcher/aptwatch)<br>[aptw-apt-domains-plain.txt](https://raw.githubusercontent.com/aptwatcher/aptwatch/main/blocklists/aptw-apt-domains-plain.txt) · 1.6 d · 🔎 4 | 105 | 85 % | 16 | 0 ✅ |
| 8 | ➖ kaum Neues | 🎣 Phishing/Betrug | [Phishing-Database/phishing](https://github.com/Phishing-Database/phishing)<br>[domains.list](https://raw.githubusercontent.com/Phishing-Database/phishing/master/additions/permanent/domains.list) · 0.2 d · 🔎 2 | 4.712 | 91 % | 408 | ⚠️ 5: ghabovethec.info, nxcli.io |
| 9 | ⚠️ pruefen | 🛡️ Sicherheit | [0xDanielLopez/TweetFeed](https://github.com/0xDanielLopez/TweetFeed)<br>[20220208.csv](https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2022/202202/20220208.csv) · 0.8 d · 🔎 12 | 0 | ? | ? | 0 ✅ |
| 10 | ⚠️ pruefen | 🛡️ Sicherheit | [0xDanielLopez/TweetFeed](https://github.com/0xDanielLopez/TweetFeed)<br>[20220509.csv](https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2022/202205/20220509.csv) · 0.8 d · 🔎 12 | 0 | ? | ? | 0 ✅ |
| 11 | ⚠️ pruefen | 🛡️ Sicherheit | [0xDanielLopez/TweetFeed](https://github.com/0xDanielLopez/TweetFeed)<br>[20260506.csv](https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2026/202605/20260506.csv) · 0.8 d · 🔎 12 | 0 | ? | ? | 0 ✅ |
| 12 | ⚠️ pruefen | 🛡️ Sicherheit | [0xDanielLopez/TweetFeed](https://github.com/0xDanielLopez/TweetFeed)<br>[20260613.csv](https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2026/202606/20260613.csv) · 0.8 d · 🔎 12 | 0 | ? | ? | 0 ✅ |
| 13 | ➖ Kopie | 🛡️ Sicherheit | [pengelana/blocklist](https://github.com/pengelana/blocklist)<br>[ek_landupdate808.txt](https://raw.githubusercontent.com/pengelana/blocklist/master/src/blacklist/stamparm/malicious/ek_landupdate808.txt) · 1.7 d · 🔎 6 | 1.954 | 48 % | 1.021 | 0 ✅ |
| 14 | ⚠️ pruefen | 🛡️ Sicherheit | [proofsoc/IoCs](https://github.com/proofsoc/IoCs)<br>[PROOF_SOC-MaliciousSHA256.txt](https://raw.githubusercontent.com/proofsoc/IoCs/main/PROOF_SOC-MaliciousSHA256.txt) · 0.0 d · 🔎 2 | 0 | ? | ? | 0 ✅ |
| 15 | ⚠️ pruefen | 🦠 Malware/C2 | [Tagoletta/SiberGuvenlikBaskanligi-API](https://github.com/Tagoletta/SiberGuvenlikBaskanligi-API)<br>[days-120-domains.txt](https://raw.githubusercontent.com/Tagoletta/SiberGuvenlikBaskanligi-API/main/data/days-120-domains.txt) · 0.0 d · 🔎 2 | 20.575 | 88 % | 2.405 | ⚠️ 1: earn.fm |
| 16 | ➖ kaum Neues | ❔ unklar | [clanto/DNS](https://github.com/clanto/DNS)<br>[tweetfeed-domains.txt](https://raw.githubusercontent.com/clanto/DNS/main/domains/cache/tweetfeed-domains.txt) · 0.7 d · 🔎 2 | 2.471 | 88 % | 292 | ⚠️ 3: aqml.org, nresystems.com |
| 17 | ❌ nein | 🦠 Malware/C2 | [XionKzn/PiHole-Lists](https://github.com/XionKzn/PiHole-Lists)<br>[BlockedMalwareDomains.txt](https://raw.githubusercontent.com/XionKzn/PiHole-Lists/master/PiHole/BlockedMalwareDomains.txt) · 0.3 d · 🔎 2 | 79 | 68 % | 25 | ⚠️ 7: baidu.com, pawns.app |
| 18 | ❌ nein | 🦠 Malware/C2 | [urldate/active-blocklists](https://github.com/urldate/active-blocklists)<br>[malware.txt](https://raw.githubusercontent.com/urldate/active-blocklists/main/active/malware.txt) · 1.9 d · 🔎 3 | 1.243.609 | 44 % | 698.813 | ⚠️ 375: 000webhost.com, 13o.net |
| 19 | ❌ nein | ❔ unklar | [OneOncologyIT/Palo-Alto---BlockList](https://github.com/OneOncologyIT/Palo-Alto---BlockList)<br>[DomainList](https://raw.githubusercontent.com/OneOncologyIT/Palo-Alto---BlockList/main/DomainList) · 0.0 d · 🔎 2 | 3.124 | 44 % | 1.759 | ⚠️ 87: action1.com, adlooxtracking.com |
| 20 | ❌ nein | 🎣 Phishing/Betrug | [clanto/DNS](https://github.com/clanto/DNS)<br>[block-phishing.txt](https://raw.githubusercontent.com/clanto/DNS/main/dist/domains/block-phishing.txt) · 0.7 d · 🔎 2 | 470.864 | 88 % | 57.034 | ⚠️ 9: apkpure.com, ffm.to |
| 21 | ❌ nein | 🎣 Phishing/Betrug | [clanto/DNS](https://github.com/clanto/DNS)<br>[block-phishing-strict.txt](https://raw.githubusercontent.com/clanto/DNS/main/dist/domains/block-phishing-strict.txt) · 0.7 d · 🔎 2 | 470.858 | 88 % | 57.034 | ⚠️ 7: ffm.to, genspark.ai |
| 22 | ➖ kaum Neues | 🦠 Malware/C2 | [Tagoletta/SiberGuvenlikBaskanligi-API](https://github.com/Tagoletta/SiberGuvenlikBaskanligi-API)<br>[days-30-domains.txt](https://raw.githubusercontent.com/Tagoletta/SiberGuvenlikBaskanligi-API/main/data/days-30-domains.txt) · 0.0 d · 🔎 2 | 6.298 | 100 % | 0 | 0 ✅ |
| 23 | ➖ kaum Neues | 🦠 Malware/C2 | [Jam0k/Public-Feeds-IOCs](https://github.com/Jam0k/Public-Feeds-IOCs)<br>[domains.txt](https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/domains.txt) · 1.0 d · 🔎 2 | 534 | 100 % | 0 | 0 ✅ |
| 24 | ➖ kaum Neues | 🦠 Malware/C2 | [stamparm/trails](https://github.com/stamparm/trails)<br>[lummac2.txt](https://raw.githubusercontent.com/stamparm/trails/main/malware/lummac2.txt) · 1.2 d · 🔎 5 | 17.499 | 100 % | 0 | 0 ✅ |
| 25 | ❌ nein | 🦠 Malware/C2 | [Tagoletta/SiberGuvenlikBaskanligi-API](https://github.com/Tagoletta/SiberGuvenlikBaskanligi-API)<br>[full-domains.txt](https://raw.githubusercontent.com/Tagoletta/SiberGuvenlikBaskanligi-API/main/data/full-domains.txt) · 0.0 d · 🔎 2 | 485.082 | 31 % | 334.748 | ⚠️ 26: 1fichier.com, 713mtauburnctcolumbusoh43085.st |
| 26 | ❌ nein | 📢 Werbung/Tracker | [aptwatcher/aptwatch](https://github.com/aptwatcher/aptwatch)<br>[aptw-apt-combined.hosts](https://raw.githubusercontent.com/aptwatcher/aptwatch/main/blocklists/aptw-apt-combined.hosts) · 0.1 d · 🔎 4 | 105 | 85 % | 16 | 0 ✅ |
| 27 | ➖ kaum Neues | 🦠 Malware/C2 | [Tagoletta/SiberGuvenlikBaskanligi-API](https://github.com/Tagoletta/SiberGuvenlikBaskanligi-API)<br>[days-60-domains.txt](https://raw.githubusercontent.com/Tagoletta/SiberGuvenlikBaskanligi-API/main/data/days-60-domains.txt) · 0.0 d · 🔎 2 | 10.979 | 100 % | 0 | ⚠️ 1: earn.fm |
| 28 | ❌ nein | 🦠 Malware/C2 | [clanto/DNS](https://github.com/clanto/DNS)<br>[block-malware.txt](https://raw.githubusercontent.com/clanto/DNS/main/dist/domains/block-malware.txt) · 0.7 d · 🔎 2 | 152.427 | 99 % | 1.736 | ⚠️ 129: 000webhost.com, 0xrpc.io |
| 29 | ❌ nein | ❔ unklar | [mklipstine/MAL_DOMAINS](https://github.com/mklipstine/MAL_DOMAINS)<br>[2025-02-14 Mal_Domains.txt](https://raw.githubusercontent.com/mklipstine/MAL_DOMAINS/main/2025-02-14%20Mal_Domains.txt) · 1.9 d · 🔎 3 | 4.814 | 43 % | 2.756 | ⚠️ 8: apisyncs.com, cafe24.com |
| 30 | ❌ nein | ❔ unklar | [horrorclause/piHoleBlockList](https://github.com/horrorclause/piHoleBlockList)<br>[tytBlocks.txt](https://raw.githubusercontent.com/horrorclause/piHoleBlockList/main/tytBlocks.txt) · 1.1 d · 🔎 2 | 2.356 | 34 % | 1.567 | ⚠️ 26: 33across.com, amung.us |

## Bedeutung

- **Reihenfolge:** nach Score (Frische am staerksten, Abzuege fuer beliebte Domains, Abdeckung und genutzte Listen). Score, Format, Groesse und Datum stehen in `dns_blocklists_schaddomains.json`.
- **Liste:** Repo-Link, darunter die Datei (Link = Download-Adresse fuer Unbound) und ihr Alter in Tagen.
- **Tipp:** ✅ einbauen = Schutz-Kategorie, 0 beliebte Domains, mind. 500 neue · ⚠️ pruefen · ❌ nicht (Gluecksspiel/Erwachsene/Werbung, >5 beliebte Domains) · ➖ bringt kaum Neues oder ist eine Kopie.
- **Kategorie:** erkannt an Dateipfad, Repo-Name/-Beschreibung und am Inhalt (Anteil Gluecksspiel-/Erwachsenen-Namen ab 30 %).
- **✅ schon drin** = URL steht schon in Unbound oder NETSHIELD · **➖ Kopie** = Spiegel einer genutzten Quelle unter anderem Konto · **❔ zu gross** = Datei nicht voll pruefbar.
- **Schon gesperrt / Neu fuer mich:** Abgleich mit allen eigenen Unbound-Listen (eigene URLs + AdGuard, StevenBlack, OISD NSFW, Hagezi Pro++/TIF/DoH-Bypass + Unbound-Wildcard-Domains wie pages.dev/workers.dev), exakt und ueber die Hauptdomain (Wildcard). Score-Abzug ab 80 % (-10) und 95 % (-25) Abdeckung.
- **Beliebte Domains:** Treffer aus den 20.000 meistbesuchten Domains (Tranco). Jeder Treffer waere eine echte Seite. die gesperrt wuerde.
- **Eintraege:** Anzahl Domains in der ganzen Datei (nicht nur Stichprobe).
- **OPNsense direkt = Ja:** Stichprobe besteht zu mindestens 98 % aus reinen Domains/Wildcards.
- **dnsmasq / hosts / adblock:** gefunden, aber nicht als direkte reine Domainliste markiert.
- **Maximal 7 Tage alt:** aeltere Listen werden gar nicht erst im Report ausgegeben.

Der Score sagt nichts darueber aus, ob eine Liste garantiert frei von False Positives ist.
