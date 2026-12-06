"""
KEVlar - Vendor risk pesato sul ransomware
==========================================
Legge il catalogo pubblico CISA KEV (Known Exploited Vulnerabilities: le
vulnerabilita' NOTE COME SFRUTTATE nel mondo reale) e produce una vista
"rischio per vendor" pensata per orientare le SCELTE di stack/perimetro e la
prioritizzazione delle patch - non solo per difendere.

Perche' non il conteggio grezzo
-------------------------------
Il numero di KEV per vendor e' una TRAPPOLA-POPOLARITA': i prodotti ubiqui
(Windows, Chrome, Linux) dominano la classifica perche' sono i piu' usati e
scrutinati, non perche' siano i peggiori. Il segnale di QUALITA' e' un altro:

- quante KEV finiscono ARMATE dal ransomware (campo knownRansomwareCampaignUse)
  e il loro RAPPORTO sul totale del vendor -> un tasso alto e' tipico di
  edge/appliance (VPN, firewall, gateway, NAS): la porta d'ingresso preferita;
- il TREND recente (KEV aggiunte negli ultimi mesi) -> chi "scotta" ora.

Dato pubblico CISA -> il report e' TLP:CLEAR (condivisibile senza restrizioni).

Uso:
    python kevlar.py                  # scarica il KEV da CISA e genera il report
    python kevlar.py --file kev.json  # usa un catalogo locale gia' scaricato
    python kevlar.py --no-download    # usa la cache locale se presente

Nessuna dipendenza esterna: solo libreria standard, Python 3.9+.

Autore: Manuel Carletti - https://www.linkedin.com/in/manuel-c-3b72b7125/
Licenza: MIT.
"""
import argparse
import base64
import collections
import csv
import datetime
import hashlib
import io
import json
import shutil
import ssl
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BASE_DIR = Path(__file__).resolve().parent
CACHE_PATH = BASE_DIR / "cisa_kev_catalog.json"
OUTPUT_DIR = BASE_DIR / "output"
MESI_TREND = 12
# Campione minimo di KEV per comparire nella classifica PER-TASSO: sotto questa
# soglia un ratio (es. 2 KEV entrambe ransomware = 100%) e' rumore statistico.
MIN_KEV_RATIO = 10
# Il catalogo pesa ~2 MB: una risposta molto piu' grande non e' il catalogo atteso.
MAX_BYTES_CATALOGO = 50 * 1024 * 1024
# Soglia di plausibilita' del download: il catalogo ha ~1750 voci e cresce (CISA
# non ne toglie). Molte meno = troncato o manipolato: non diventa la dashboard.
MIN_KEV_PLAUSIBILI = 1000
# Unico posto da cui si scarica: HTTPS su cisa.gov, anche dopo un redirect.
DOMINIO_FONTE = "cisa.gov"


def _verifica_url(url):
    """Ammette solo https:// su cisa.gov o un suo sottodominio. Un redirect verso
    http:// (dato in chiaro, manomettibile) o verso un altro host viene rifiutato:
    meglio un workflow fermo, con online la pagina buona, che un dato non fidato."""
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not (host == DOMINIO_FONTE or host.endswith("." + DOMINIO_FONTE)):
        raise ValueError(f"connessione rifiutata: {url} non e' https:// su {DOMINIO_FONTE}")


class _RedirectSicuro(urllib.request.HTTPRedirectHandler):
    """Segue i redirect solo se la destinazione passa _verifica_url."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _verifica_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _contesto_tls():
    """TLS verificato (certificato + hostname, CA di sistema) e minimo TLS 1.2."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _apri(url, timeout):
    """Connessione in uscita blindata: TLS verificato, redirect controllati,
    timeout. Unico punto del programma che apre la rete."""
    _verifica_url(url)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_contesto_tls()),
                                         _RedirectSicuro())
    req = urllib.request.Request(url, headers={"User-Agent": "KEVlar"})
    return opener.open(req, timeout=timeout)


def scarica_kev(url=CISA_KEV_URL, cache=CACHE_PATH, timeout=30):
    """Scarica il catalogo CISA KEV (dato pubblico) in cache locale e ritorna il path.
    Lo valida PRIMA di sovrascrivere la cache: una risposta anomala (pagina
    d'errore, file troncato, enorme o implausibilmente piccolo) solleva ValueError
    e la cache buona resta."""
    with _apri(url, timeout) as r:
        _verifica_url(r.geturl())  # anche l'URL finale, dopo eventuali redirect
        dati = r.read(MAX_BYTES_CATALOGO + 1)
    if len(dati) > MAX_BYTES_CATALOGO:
        raise ValueError(f"risposta oltre {MAX_BYTES_CATALOGO} byte: non e' il catalogo atteso")
    try:
        vulns, _ = _estrai_kev(json.loads(dati))
    except ValueError:
        vulns = []
    if not vulns:
        raise ValueError("il download non contiene vulnerabilita' "
                         "(pagina d'errore o formato del catalogo cambiato?)")
    if len(vulns) < MIN_KEV_PLAUSIBILI:
        raise ValueError(f"il download ha solo {len(vulns)} vulnerabilita' (attese almeno "
                         f"{MIN_KEV_PLAUSIBILI}): catalogo troncato o anomalo, non lo uso")
    _verifica_campo_ransomware(vulns)
    Path(cache).write_bytes(dati)
    return Path(cache)


def _e_ransomware(v):
    """La voce e' legata a una campagna ransomware secondo CISA ("Known")."""
    return str(_campo(v, "knownRansomwareCampaignUse")).strip().lower() == "known"


def _verifica_campo_ransomware(vulns):
    """Il tasso ransomware e' il cuore di KEVlar, ma nello schema CISA il campo
    knownRansomwareCampaignUse non e' obbligatorio. Se sparisse o cambiasse nome o
    valori, KEVlar pubblicherebbe 0% ovunque: una dashboard sbagliata ma credibile.
    Su un catalogo di dimensione reale (>= MIN_KEV_PLAUSIBILI voci; oggi ~360 su
    ~1800 sono "Known") zero voci "Known" vuol dire formato cambiato: ValueError,
    e online resta la versione precedente. Sotto quella soglia (cataloghi di
    prova, --file) non controlla."""
    if len(vulns) >= MIN_KEV_PLAUSIBILI and not any(_e_ransomware(v) for v in vulns):
        raise ValueError(f"nessuna delle {len(vulns)} vulnerabilita' risulta legata al "
                         "ransomware (campo knownRansomwareCampaignUse assente o cambiato?): "
                         "non pubblico una dashboard a 0%")


def _campo(v, *nomi):
    for n in nomi:
        if v.get(n):
            return v[n]
    return ""


# Lunghezza massima di un nome vendor/prodotto: i reali arrivano a ~180 caratteri.
MAX_LEN_NOME = 200


def _testo_pulito(x, maxlen=MAX_LEN_NOME):
    """Nome da dato esterno reso sicuro e leggibile: spazi compattati, via i
    caratteri di controllo e di formato Unicode (Cc/Cf: invisibili, inversione
    del verso del testo stile "Trojan Source"), lunghezza massima. Vuoto -> '?'."""
    s = " ".join(str(x).split())
    s = "".join(c for c in s if unicodedata.category(c) not in ("Cc", "Cf"))
    s = " ".join(s.split())
    if len(s) > maxlen:
        s = s[:maxlen - 1].rstrip() + "…"
    return s or "?"


def _estrai_kev(kev):
    """(vulnerabilita, versione) da un catalogo gia' decodificato. Robusto al
    formato: lista nuda o dict CISA; qualunque altra forma (numero, stringa,
    campo non-lista, voci non-dict) non fa crashare, conta come nessun dato."""
    if isinstance(kev, list):
        vulns, ver = kev, "?"
    elif isinstance(kev, dict):
        vulns = kev.get("vulnerabilities") or kev.get("cves") or []
        ver = kev.get("catalogVersion", "?")
    else:
        return [], "?"
    if not isinstance(vulns, list):
        return [], "?"
    return [v for v in vulns if isinstance(v, dict)], _testo_pulito(ver, maxlen=40)


def carica_kev(path):
    """Ritorna (lista_vulnerabilita, versione_catalogo). Robusto al formato."""
    try:
        kev = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):  # include JSON e UTF-8 non validi
        return [], "?"
    return _estrai_kev(kev)


def aggrega_vendor(vulns, oggi=None, mesi_trend=MESI_TREND):
    """Per ogni vendor: kev totali, ransomware-linked, recenti (ultimi N mesi),
    ratio ransomware/kev, prodotti (KEV e ransomware per prodotto). Ritorna
    {vendor: {...}}."""
    oggi = oggi or datetime.date.today()
    soglia_giorni = mesi_trend * 30
    agg = {}
    for v in vulns:
        vd = _testo_pulito(_campo(v, "vendorProject", "vendor") or "?")
        d = agg.setdefault(vd, {"kev": 0, "ransomware": 0, "recenti": 0,
                                "prodotti": collections.Counter(),
                                "prodotti_ransomware": collections.Counter()})
        # Nome prodotto come lo scrive CISA, solo ripulito (spazi iniziali/doppi,
        # caratteri invisibili). Nessuna unificazione delle varianti: sarebbe
        # un'interpretazione, non il dato.
        prodotto = _testo_pulito(_campo(v, "product") or "?")
        d["kev"] += 1
        d["prodotti"][prodotto] += 1
        if _e_ransomware(v):
            d["ransomware"] += 1
            d["prodotti_ransomware"][prodotto] += 1
        da = _campo(v, "dateAdded")
        try:
            if (oggi - datetime.date.fromisoformat(str(da)[:10])).days <= soglia_giorni:
                d["recenti"] += 1
        except (ValueError, TypeError):
            pass
    for d in agg.values():
        d["ratio"] = round(d["ransomware"] / d["kev"], 3) if d["kev"] else 0.0
    return agg


def classifica_ransomware(agg, top=15):
    """Vendor ordinati per numero assoluto di KEV armate dal ransomware."""
    return sorted(agg.items(), key=lambda kv: (kv[1]["ransomware"], kv[1]["kev"]),
                  reverse=True)[:top]


def classifica_tasso(agg, min_kev=MIN_KEV_RATIO, top=15):
    """Vendor ordinati per TASSO di weaponizzazione, escludendo i campioni troppo
    piccoli (dove un ratio alto sarebbe solo rumore statistico)."""
    grandi = [(vd, d) for vd, d in agg.items() if d["kev"] >= min_kev]
    return sorted(grandi, key=lambda kv: kv[1]["ratio"], reverse=True)[:top]


def classifica_recenti(agg, top=15):
    """Vendor con piu' KEV aggiunte nella finestra di trend, solo se > 0."""
    ordinati = sorted(agg.items(), key=lambda kv: kv[1]["recenti"], reverse=True)
    return [(vd, d) for vd, d in ordinati[:top] if d["recenti"] > 0]


def _pct(d):
    """Tasso ransomware in percentuale intera, arrotondato (mezzo in su) dai
    conteggi interi. UNICO arrotondamento per tabelle, grafico, filtro e --stack:
    prima le tabelle troncavano (9/11 -> 81%) e il grafico arrotondava (82%)."""
    return (200 * d["ransomware"] + d["kev"]) // (2 * d["kev"]) if d["kev"] else 0


def _nota_prodotto(d, lang="it"):
    """'tutte su X' / "per lo piu' X" se un prodotto domina le KEV del vendor,
    altrimenti ''. Cosi' "JetBrains 100%" si legge "tutte su TeamCity"."""
    if not d.get("prodotti"):
        return ""
    pn, pc = d["prodotti"].most_common(1)[0]
    if pc == d["kev"]:
        return TESTI[lang]["tutte_su"].format(p=pn)
    if pc >= d["kev"] * 0.6:
        return TESTI[lang]["per_lo_piu"].format(p=pn)
    return ""


def _prodotti_vendor(d, top=10):
    """Prodotti del vendor per numero di KEV (a parita', per ransomware):
    ([(prodotto, kev, ransomware), ...] i primi `top`, resto) dove resto e'
    (n_prodotti, kev, ransomware) di quelli oltre il taglio, o None."""
    rw = d.get("prodotti_ransomware", {})
    righe = sorted(((p, n, rw.get(p, 0)) for p, n in d.get("prodotti", {}).items()),
                   key=lambda r: (-r[1], -r[2], r[0]))
    oltre = righe[top:]
    resto = (len(oltre), sum(r[1] for r in oltre), sum(r[2] for r in oltre)) if oltre else None
    return righe[:top], resto


def _cella_md(x):
    """Cella di tabella Markdown da dato esterno: una riga sola, '\\' e '|'
    escapati, cosi' un nome con '|' (o che finisce in '\\') non spezza la
    tabella ne' sposta i valori nella colonna sbagliata."""
    return " ".join(str(x).split()).replace("\\", "\\\\").replace("|", "\\|")


def _tabella(righe, intestazione):
    out = ["| " + " | ".join(intestazione) + " |",
           "|" + "|".join([" --- "] * len(intestazione)) + "|"]
    for r in righe:
        out.append("| " + " | ".join(_cella_md(x) for x in r) + " |")
    return "\n".join(out)


def genera_report(agg, catalog_version="?", oggi=None, top=15) -> str:
    oggi = oggi or datetime.date.today()
    totale = sum(d["kev"] for d in agg.values())
    tot_ransom = sum(d["ransomware"] for d in agg.values())
    perc = int(round(tot_ransom / totale * 100)) if totale else 0

    t1 = _tabella(
        [(vd, d["kev"], d["ransomware"], f"{_pct(d)}%", d["recenti"])
         for vd, d in classifica_ransomware(agg, top)],
        ["Vendor", "KEV", "Ransomware", "Tasso", f"Ultimi {MESI_TREND}m"])

    t2 = _tabella(
        [(vd, d["kev"], f"{_pct(d)}%")
         for vd, d in classifica_tasso(agg, top=top)],
        ["Vendor", "KEV", "Tasso ransomware"])

    t3 = _tabella(
        [(vd, d["recenti"], d["kev"]) for vd, d in classifica_recenti(agg, top)],
        ["Vendor", f"Ultimi {MESI_TREND}m", "KEV totali"])

    return f"""**TLP:CLEAR**

# KEVlar - Vendor Risk Report ({oggi.strftime('%Y-%m')})

Fonte: **CISA KEV** (Known Exploited Vulnerabilities), catalogo {catalog_version}.
Vulnerabilita' sfruttate nel wild: **{totale}** (di cui armate dal ransomware:
**{tot_ransom}**, il {perc}%). Vendor distinti: {len(agg)}.

> **Come leggerlo.** Il numero di KEV da solo e' fuorviante: i prodotti ubiqui
> (Windows, Chrome, Linux) sono in cima perche' piu' usati e scrutinati, non
> perche' peggiori. Il segnale che orienta una scelta e' il **tasso di
> weaponizzazione** (quante falle sfruttate finiscono armate) e il **trend
> recente**. Un tasso alto con campione ampio = tipicamente edge/appliance
> (VPN, firewall, gateway, NAS): la porta d'ingresso preferita.

## 1. Weaponizzazione ransomware (segnale principale)
Vendor le cui KEV sfruttate finiscono piu' spesso in campagne ransomware.

{t1}

## 2. Tasso di weaponizzazione (campione >= {MIN_KEV_RATIO} KEV)
Il cluster "pensaci due volte / patcha aggressivo" - spesso edge/appliance.

{t2}

## 3. Trend: KEV aggiunte negli ultimi {MESI_TREND} mesi
Chi "scotta" ora.

{t3}

---

## Note e limiti
- Dati dal catalogo **pubblico** CISA KEV: una fotografia alla data del catalogo,
  che cambia a ogni aggiornamento.
- Il tasso di weaponizzazione e' **una lente** per prioritizzare patch e perimetro,
  **non** un giudizio sulla qualita' o sicurezza complessiva di un prodotto o di
  un'azienda. Un vendor molto diffuso e analizzato puo' avere numeri alti proprio
  per questo.
- La classificazione "ransomware" e' quella pubblicata da CISA (campo
  knownRansomwareCampaignUse), non un'attribuzione dell'autore.
- I nomi dei vendor sono citati a fini informativi/descrittivi, per riferirsi ai
  rispettivi prodotti. Nessuna affiliazione o endorsement e' implicata; i marchi
  appartengono ai rispettivi titolari.

*Generato da KEVlar (kevlar.py) su dato pubblico CISA KEV.*

**TLP:CLEAR** - This document may be distributed without restriction.
"""


def _esc(s):
    """Escape HTML dei nomi vendor (dato esterno da CISA). Copre anche apici e
    virgolette: cosi' e' sicuro anche se un valore finisce in un attributo (es.
    il filtro client-side del giorno 4), non solo nel testo."""
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


class _Html(str):
    """Markup gia' sicuro, generato da noi con soli numeri (mai da dato esterno):
    _tabella_html lo inserisce cosi' com'e'. Tutto il resto viene escapato."""


def _e_numero(x):
    """Cella numerica (per l'ordinamento): int/float o testo tipo "82%"."""
    if isinstance(x, _Html):
        x = x.split("<", 1)[0]
    return isinstance(x, (int, float)) or (isinstance(x, str) and x.rstrip("%").isdigit())


def _tabella_html(righe, intestazione, id_tab=None, ordinabile=True):
    """Tabella con dati escapati. class="ord" + data-tipo per colonna: lo script
    la rende ordinabile cliccando le intestazioni (senza JS resta una tabella
    normale, completa e leggibile). ordinabile=False: tabella semplice."""
    tipi = ["num" if righe and all(_e_numero(r[i]) for r in righe) else "txt"
            for i in range(len(intestazione))]
    th = "".join(f'<th data-tipo="{t}">{_esc(h)}</th>' for h, t in zip(intestazione, tipi))
    corpo = "\n".join(
        "<tr>" + "".join(f"<td>{x if isinstance(x, _Html) else _esc(x)}</td>" for x in r)
        + "</tr>" for r in righe)
    id_attr = f' id="{_esc(id_tab)}"' if id_tab else ""
    classe = ' class="ord"' if ordinabile else ""
    return (f'<div class="tw"><table{classe}{id_attr}>\n<thead><tr>{th}</tr></thead>\n'
            f'<tbody>\n{corpo}\n</tbody></table></div>')


# Esempio di stack di una PMI italiana: per ogni ruolo, i vendor piu' diffusi
# (nomi come li scrive CISA). E' un ESEMPIO dichiarato, non una statistica: non
# esiste una fonte pubblica sullo "stack medio". I nomi mostrati sono questi,
# scritti da noi; i numeri arrivano dal catalogo a ogni rigenerazione.
STACK_PMI = [
    ("Posta, Office, Windows", "Email, Office, Windows", ["Microsoft"]),
    ("Firewall / VPN", "Firewall / VPN", ["SonicWall", "Fortinet", "Zyxel", "WatchGuard"]),
    ("NAS", "NAS", ["QNAP", "Synology"]),
    ("Backup", "Backup", ["Veeam"]),
    ("Virtualizzazione", "Virtualization", ["VMware"]),
    ("PDF e browser", "PDF and browser", ["Adobe", "Google"]),
    ("Router / Wi-Fi", "Router / Wi-Fi", ["D-Link", "TP-Link"]),
    ("Accesso remoto", "Remote access", ["TeamViewer", "AnyDesk"]),
    ("Gestionale", "Business software (ERP)", ["Zucchetti", "TeamSystem"]),
]


def _stack_pmi_html(agg, lang="it"):
    """Sezione "Esempio: lo stack di una PMI italiana": una riga per ruolo, i suoi
    vendor ordinati per tasso (chi non e' nel KEV in fondo, detto chiaramente),
    asterisco sui campioni piccoli. Corrispondenza ESATTA sul nome del vendor
    (niente sottostringhe: "Google" non deve agganciare altri nomi). In testa, i
    tassi piu' alti tra i vendor con campione sufficiente, ricalcolati a ogni
    rigenerazione. Ritorna (frase_in_evidenza, tabella)."""
    T = TESTI[lang]
    per_nome = {vd.lower(): d for vd, d in agg.items()}
    righe, candidati = [], []
    for ruolo_it, ruolo_en, vendors in STACK_PMI:
        ruolo = ruolo_it if lang == "it" else ruolo_en
        presenti = [(v, per_nome[v.lower()]) for v in vendors if v.lower() in per_nome]
        assenti = [v for v in vendors if v.lower() not in per_nome]
        presenti.sort(key=lambda x: (-_pct(x[1]), -x[1]["kev"], x[0]))
        pezzi = []
        for v, d in presenti:
            cp = (f'<span class="cp" title="{_esc(T["cp_titolo"])}">*</span>'
                  if d["kev"] < MIN_KEV_RATIO else "")
            pezzi.append(f'<strong>{_esc(v)}</strong> {d["kev"]} KEV &middot; {_pct(d)}%{cp}')
            if d["kev"] >= MIN_KEV_RATIO:
                candidati.append((_pct(d), d["kev"], v, ruolo))
        pezzi += [f'{_esc(v)}: {T["non_nel_kev"]}' for v in assenti]
        righe.append((ruolo, _Html(" &nbsp;|&nbsp; ".join(pezzi))))
    candidati.sort(key=lambda c: (-c[0], -c[1], c[2]))
    top = ", ".join(f"{_esc(v)} ({_esc(r)}) {p}%" for p, _k, v, r in candidati[:3])
    frase = T["pmi_top"].format(top=top) if top else ""
    return frase, _tabella_html(righe, [T["col_ruolo"], T["col_vendor_tasso"]],
                                id_tab="pmi-tab", ordinabile=False)


def _tabella_tutti_html(agg, lang="it"):
    """Tutti i vendor (stesse righe dei dati aperti, piu' KEV prima). Il tasso dei
    campioni piccoli porta un asterisco: ordinando per tasso i 4/4 = 100% salgono
    in cima, e devono restare riconoscibili come poco significativi."""
    T = TESTI[lang]
    righe = []
    for r in _righe_vendor(agg):
        tasso = f"{r['tasso_percento']}%"
        if r["kev"] < MIN_KEV_RATIO:
            tasso = _Html(f'{tasso}<span class="cp" title="{_esc(T["cp_titolo"])}">*</span>')
        righe.append((r["vendor"], r["kev"], r["ransomware"], tasso, r["recenti"],
                      r["prodotto_principale"]))
    return _tabella_html(righe, ["Vendor", "KEV", "Ransomware", T["col_tasso"],
                                 T["col_recenti"], T["col_prodotto_princ"]],
                         id_tab="tv-tab")


def _grafico_tasso_svg(agg, top=12, min_kev=MIN_KEV_RATIO, lang="it"):
    """Barre orizzontali del TASSO di weaponizzazione per vendor. Serie singola
    -> un solo colore, nessuna legenda, etichette dirette, asse da 0 a 100%
    (onesto). SVG inline, nessun JS: tooltip via <title>, la tabella sotto fa da
    'table view'. Colori via classi CSS -> si adattano al tema chiaro/scuro."""
    righe = classifica_tasso(agg, min_kev=min_kev, top=top)
    if not righe:
        return ""
    barH, gap, top_m, bot_m = 22, 10, 34, 14
    x_lab, x0, x1, W = 184, 196, 620, 680
    H = top_m + len(righe) * (barH + gap) - gap + bot_m
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" '
         f'aria-label="{_esc(TESTI[lang]["grafico_aria"])}" '
         f'class="kev-chart">']
    for tick in (0, 25, 50, 75, 100):  # asse da 0: lunghezza proporzionale al tasso
        gx = x0 + (x1 - x0) * tick / 100
        p.append(f'<line class="kev-grid" x1="{gx:.1f}" y1="{top_m - 6}" '
                 f'x2="{gx:.1f}" y2="{H - bot_m}"/>')
        p.append(f'<text class="kev-ax" x="{gx:.1f}" y="{top_m - 10}" '
                 f'text-anchor="middle">{tick}%</text>')
    y = top_m
    for vd, d in righe:
        bw = max((x1 - x0) * d["ratio"], 2)
        pct = _pct(d)
        cy = y + barH / 2 + 4
        p.append(f'<g><title>{_esc(vd)}: {pct}% ({d["ransomware"]}/{d["kev"]} KEV)</title>'
                 f'<text class="kev-lab" x="{x_lab}" y="{cy:.1f}" text-anchor="end">'
                 f'{_esc(vd[:22])}</text>'
                 f'<rect class="kev-bar" x="{x0}" y="{y}" width="{bw:.1f}" '
                 f'height="{barH}" rx="4"/>'
                 f'<text class="kev-val" x="{x0 + bw + 6:.1f}" y="{cy:.1f}">{pct}%</text></g>')
        y += barH + gap
    p.append('</svg>')
    return f'<figure class="kev-fig">{"".join(p)}</figure>'


def _dettaglio_prodotti_html(agg, top=15, top_prodotti=10, lang="it"):
    """Un <details> per ogni vendor delle classifiche (per ransomware e per
    tasso): dentro, i suoi prodotti con KEV e ransomware. Elemento HTML nativo,
    si apre al clic senza JS -> la CSP resta com'e'. Per prodotto solo conteggi,
    niente percentuali: su 1-4 KEV un tasso sarebbe rumore."""
    scelti = dict(classifica_ransomware(agg, top))
    scelti.update(classifica_tasso(agg, top=top))
    ordinati = sorted(scelti.items(), key=lambda kv: (kv[1]["ransomware"], kv[1]["kev"]),
                      reverse=True)
    T = TESTI[lang]
    blocchi = []
    for vd, d in ordinati:
        righe, resto = _prodotti_vendor(d, top_prodotti)
        if resto:
            righe = righe + [(T["altri_prodotti"].format(n=resto[0]), resto[1], resto[2])]
        meta = [f"{d['kev']} KEV", f"{_pct(d)}% ransomware",
                _nota_prodotto(d, lang) or T["n_prodotti"].format(n=len(d.get("prodotti", {})))]
        if d["kev"] < MIN_KEV_RATIO:
            meta.append(T["campione_piccolo"])
        tabella = _tabella_html(righe, [T["col_prodotto_cisa"], "KEV", "Ransomware"])
        blocchi.append(f'<details class="kp"><summary><strong>{_esc(vd)}</strong> '
                       f'<span class="kp-meta">{" &middot; ".join(_esc(m) for m in meta)}'
                       f'</span></summary>\n{tabella}\n</details>')
    return "\n".join(blocchi)


# CSS in costante a parte: stringa normale (parentesi letterali, niente doubling
# nelle f-string). Token su :root + override dark via prefers-color-scheme.
_HTML_CSS = """
:root { --bg:#f7f8fa; --fg:#1b1f24; --muted:#5a6572; --card:#fff; --bordo:#e2e6eb;
  --accent:#b4232a; --accent-soft:#fbeaea; --th:#eef1f4; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1216; --fg:#e6e9ed;
  --muted:#9aa4b0; --card:#161a20; --bordo:#2a3139; --accent:#ff6b72;
  --accent-soft:#2a1618; --th:#1c2128; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
.wrap { max-width:920px; margin:0 auto; padding:32px 16px 64px; }
.tlp { font:700 12px/1 system-ui; letter-spacing:.08em; color:var(--muted); }
h1 { font-size:1.9rem; margin:.2em 0 .1em; }
h2 { font-size:1.25rem; margin:2em 0 .2em; border-bottom:2px solid var(--bordo);
  padding-bottom:.25em; }
.sotto { color:var(--muted); margin:0 0 1em; }
.stat { display:flex; flex-wrap:wrap; gap:10px; margin:18px 0; }
.stat div { background:var(--card); border:1px solid var(--bordo); border-radius:10px;
  padding:10px 14px; }
.stat b { font-size:1.4rem; display:block; }
.callout { background:var(--accent-soft); border-left:4px solid var(--accent);
  border-radius:8px; padding:12px 16px; margin:18px 0; }
.tw { overflow-x:auto; }
table { border-collapse:collapse; width:100%; background:var(--card);
  border:1px solid var(--bordo); border-radius:10px; margin:8px 0 4px; font-size:.95rem; }
th,td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--bordo); }
th { background:var(--th); font-weight:600; }
td:not(:first-child),th:not(:first-child) { text-align:right; white-space:nowrap; }
tbody tr:last-child td { border-bottom:0; }
.note { color:var(--muted); font-size:.9rem; }
footer { margin-top:2.5em; color:var(--muted); font-size:.85rem;
  border-top:1px solid var(--bordo); padding-top:1em; }
a { color:var(--accent); }
.kev-fig { margin:12px 0 4px; overflow-x:auto; }
.kev-chart { max-width:680px; }
.kev-chart text { font:12px system-ui,-apple-system,sans-serif; }
.kev-grid { stroke:var(--bordo); stroke-width:1; }
.kev-ax { fill:var(--muted); }
.kev-lab { fill:var(--fg); }
.kev-val { fill:var(--fg); font-weight:600; }
.kev-bar { fill:var(--accent); }
[hidden] { display:none !important; }
#kv-in, #tv-in { width:100%; max-width:420px; padding:8px 10px; border:1px solid var(--bordo);
  border-radius:8px; background:var(--card); color:var(--fg);
  font:15px system-ui,-apple-system,sans-serif; }
.kv-out { margin:10px 0 2px; font-size:.95rem; }
.kv-out ul { margin:6px 0; padding-left:20px; }
.kv-out li { margin:2px 0; }
details.kp { background:var(--card); border:1px solid var(--bordo); border-radius:10px;
  margin:8px 0; }
details.kp > summary { cursor:pointer; padding:10px 14px; }
details.kp[open] > summary { border-bottom:1px solid var(--bordo); }
.kp-meta { color:var(--muted); font-size:.92rem; }
details.kp .tw { padding:4px 8px 8px; }
details.kp table { border:0; margin:0; }
.ord-b { font:inherit; font-weight:600; color:inherit; background:none; border:0; padding:0;
  cursor:pointer; text-align:inherit; }
.ord-b::after { content:" \\2195"; color:var(--muted); font-weight:400; }
th[aria-sort="ascending"] .ord-b::after { content:" \\25B2"; color:var(--accent); }
th[aria-sort="descending"] .ord-b::after { content:" \\25BC"; color:var(--accent); }
.ord-b:focus-visible, .tv-piu:focus-visible { outline:2px solid var(--accent);
  outline-offset:2px; border-radius:4px; }
.cp { color:var(--accent); font-weight:700; }
#pmi-tab td, #pmi-tab th { text-align:left; white-space:normal; }
#pmi-tab td:first-child { white-space:nowrap; font-weight:600; }
.tv-cerca { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin:8px 0; }
.tv-piu { margin:8px 0 0; padding:8px 14px; border:1px solid var(--bordo); border-radius:8px;
  background:var(--card); color:var(--fg); font:600 14px system-ui,-apple-system,sans-serif;
  cursor:pointer; }
"""


# Logica del riquadro "Ti riguarda?" (corpo, senza i dati). Gira dopo "var K=...".
# Solo textContent / createElement sull'input utente: nessun innerHTML, nessun
# eval -> niente injection. Lo script e' permesso in CSP solo tramite il suo hash
# sha256 (calcolato alla generazione in genera_html), non con 'unsafe-inline'.
_JS_FILTRO_BODY = (
    "var b=document.getElementById('kv-in'),o=document.getElementById('kv-out');"
    "if(!b)return;"
    "function upd(){"
    "var ts=b.value.slice(0,2000).split(/[,\\n]/).map(function(s){"
    "return s.trim().toLowerCase().replace(/[^a-z0-9 ._\\/-]/g,'').slice(0,64);"
    "}).filter(Boolean).slice(0,50);"
    "o.textContent='';"
    "if(!ts.length){o.textContent=L.vuoto;return;}"
    "var tr=[],ab=[],rt=0;"
    "ts.forEach(function(t){var h=null;for(var i=0;i<K.length;i++){var dl=K[i][0].toLowerCase();"
    "if(dl.indexOf(t)>-1||t.indexOf(dl)>-1){if(!h||K[i][2]>h[2])h=K[i];}}"
    "if(h){tr.push(h);rt+=h[2];}else{ab.push(t);}});"
    "var avg=tr.length?Math.round(rt/tr.length):0;"
    "var p=document.createElement('p');p.textContent=L.dei+ts.length+L.inseriti+tr.length"
    "+L.nelkev+(tr.length?L.medio+avg+'%)':'')+'.';o.appendChild(p);"
    "if(tr.length){var u=document.createElement('ul');tr.forEach(function(x){var li=document.createElement('li');"
    "li.textContent=x[0]+' \\u2014 '+x[1]+' KEV'+(x[3]?' ('+x[3]+')':'')+', '+L.tasso+' '+x[2]+'%'"
    "+(x[1]<10?' ('+L.cp+')':'');"
    "u.appendChild(li);});o.appendChild(u);}"
    "if(ab.length){var q=document.createElement('p');q.textContent=L.nonkev"
    "+ab.join(', ')+'.';o.appendChild(q);}"
    "}"
    "b.addEventListener('input',upd);upd();"
)

# Tabelle ordinabili + ricerca e "mostra tutti" sulla tabella di tutti i vendor.
# Stesse regole del filtro: nessun innerHTML/eval/RegExp sull'input; si creano
# solo pulsanti (createElement) e si SPOSTANO righe gia' presenti (appendChild).
# La ricerca confronta testo con indexOf (niente regex -> niente ReDoS) e non
# reinserisce mai l'input nella pagina. Senza JS: tabelle intere, nessun pulsante.
_JS_TABELLE_BODY = (
    "var VIS=20;"
    "function chiave(r,c,num){var s=r.cells[c]?r.cells[c].textContent:'';"
    "if(num){var n=parseFloat(s);return isNaN(n)?-1:n;}return s.toLowerCase();}"
    "function ordina(t,c,th){var num=th.getAttribute('data-tipo')==='num',"
    "pr=th.getAttribute('aria-sort'),asc=pr==='descending'?true:(pr==='ascending'?false:!num);"
    "var hs=t.tHead.rows[0].cells;for(var k=0;k<hs.length;k++)hs[k].setAttribute('aria-sort','none');"
    "th.setAttribute('aria-sort',asc?'ascending':'descending');"
    "var tb=t.tBodies[0],ps=[];"
    "for(var i=0;i<tb.rows.length;i++)ps.push([chiave(tb.rows[i],c,num),i,tb.rows[i]]);"
    "ps.sort(function(a,b){if(a[0]<b[0])return asc?-1:1;if(a[0]>b[0])return asc?1:-1;return a[1]-b[1];});"
    "for(var j=0;j<ps.length;j++)tb.appendChild(ps[j][2]);"
    "if(t.id==='tv-tab')aggiorna();}"
    "var ts=document.querySelectorAll('table.ord');"
    "for(var i=0;i<ts.length;i++)(function(t){var hs=t.tHead.rows[0].cells;"
    "for(var c=0;c<hs.length;c++)(function(th,c){var bt=document.createElement('button');"
    "bt.type='button';bt.className='ord-b';while(th.firstChild)bt.appendChild(th.firstChild);"
    "th.appendChild(bt);th.setAttribute('aria-sort','none');"
    "bt.addEventListener('click',function(){ordina(t,c,th);});})(hs[c],c);})(ts[i]);"
    "var tt=document.getElementById('tv-tab'),q=document.getElementById('tv-in'),"
    "n=document.getElementById('tv-n'),bx=document.getElementById('tv-cerca');"
    "if(!tt||!q||!n||!bx)return;"
    "var tutto=false,pb=document.createElement('button');pb.type='button';pb.className='tv-piu';"
    "pb.setAttribute('aria-controls','tv-tab');"
    "tt.parentNode.parentNode.insertBefore(pb,tt.parentNode.nextSibling);bx.hidden=false;"
    "function aggiorna(){var s=q.value.slice(0,64).toLowerCase().trim(),rs=tt.tBodies[0].rows,v=0,m=0;"
    "for(var i=0;i<rs.length;i++){var ok=!s||rs[i].cells[0].textContent.toLowerCase().indexOf(s)>-1"
    "||rs[i].cells[5].textContent.toLowerCase().indexOf(s)>-1;if(ok)v++;"
    "var vis=ok&&(!!s||tutto||v<=VIS);rs[i].hidden=!vis;if(vis)m++;}"
    "n.textContent=(s?v:m)+L.di+rs.length+L.vendor;"
    "pb.hidden=!!s||rs.length<=VIS;pb.textContent=tutto?L.meno:L.tutti+rs.length+L.vendor;"
    "pb.setAttribute('aria-expanded',tutto?'true':'false');}"
    "pb.addEventListener('click',function(){tutto=!tutto;aggiorna();"
    "if(!tutto)document.getElementById('tutti').scrollIntoView();});"
    "q.addEventListener('input',aggiorna);aggiorna();"
)


def _json_per_script(obj):
    """JSON da incorporare in <script>: '<', '>' e '&' diventano \\u003c, \\u003e,
    \\u0026 (stessa stringa per JS, invisibili al parser HTML). Cosi' un nome
    vendor non puo' chiudere il tag ("</script>") ne' mandare il parser nello
    stato "double escaped" ("<!--<script>"), che inghiottiva il tag di chiusura,
    rompeva l'hash CSP e spegneva il filtro. Escapati anche U+2028/U+2029."""
    s = json.dumps(obj, ensure_ascii=False)
    for car, esc in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                     (" ", "\\u2028"), (" ", "\\u2029")):
        s = s.replace(car, esc)
    return s


# Indirizzo pubblico della dashboard: serve URL ASSOLUTI per l'anteprima dei link
# (Open Graph: LinkedIn, Slack, Teams scaricano titolo, descrizione e immagine) e
# per dichiarare la pagina gemella nell'altra lingua (hreflang).
SITE_URL = "https://aetheria-research.github.io/kevlar/"
# Immagine dell'anteprima: statica, 1200x630, SENZA numeri (non invecchia ogni
# lunedi'). Sta in assets/ nel repo e scrivi_report la copia accanto alla pagina.
OG_IMAGE = "og-kevlar.png"
ASSETS_DIR = BASE_DIR / "assets"

# Testi della pagina nelle due lingue. Le chiavi che finiscono nello script vanno
# in "js" (passano da _json_per_script); il resto e' HTML scritto da noi, con i
# valori esterni (vendor, versione catalogo) sempre escapizzati a parte.
TESTI = {
    "it": {
        "lang": "it", "locale": "it_IT", "base": "", "url": SITE_URL,
        "titolo_og": "KEVlar — Rischio vendor pesato sul ransomware",
        "descrizione": "Rischio per vendor pesato sul ransomware, dal catalogo pubblico "
                       "CISA KEV. TLP:CLEAR.",
        "og_alt": "KEVlar: rischio vendor dal catalogo CISA KEV, pesato sul tasso di "
                  "weaponizzazione ransomware",
        "altra_lingua": '<a href="en/" hreflang="en" lang="en">English version</a>',
        "intro": "Rischio per vendor pesato sul ransomware, dal catalogo pubblico "
                 "<strong>CISA KEV</strong>. Catalogo {ver} &middot; {data}.",
        "dati_aperti": "Dati aperti",
        "stat_kev": "vulnerabilita' sfruttate (KEV)",
        "stat_ransom": "armate dal ransomware ({perc}%)",
        "stat_vendor": "vendor distinti",
        "callout": "<strong>Come leggerlo.</strong> Il numero di KEV da solo e' fuorviante: "
                   "i prodotti ubiqui (Windows, Chrome, Linux) sono in cima perche' piu' usati e "
                   "scrutinati, non perche' peggiori. Il segnale che orienta una scelta e' il "
                   "<strong>tasso di weaponizzazione</strong> (quante falle sfruttate finiscono "
                   "armate) e il <strong>trend recente</strong>. Un tasso alto con campione ampio "
                   "= tipicamente edge/appliance (VPN, firewall, gateway, NAS): la porta "
                   "d'ingresso preferita.",
        "filtro_h2": "Ti riguarda?",
        "filtro_sotto": "Incolla i tuoi vendor/tecnologie: ti dico quali compaiono nel CISA "
                        "KEV e il tasso ransomware medio del tuo stack.",
        "filtro_aria": "I tuoi vendor, separati da virgola",
        "filtro_nota": "Assenza dal KEV = nessuna vulnerabilita' sfruttata NOTA e tracciata "
                       "da CISA: e' un buon segno, non una prova di sicurezza.",
        "s1_h2": "1. Weaponizzazione ransomware (segnale principale)",
        "s1_sotto": "Vendor le cui KEV sfruttate finiscono piu' spesso in campagne ransomware.",
        "link_prodotti": "Su quali prodotti?", "link_tutti": "Tutti i vendor",
        "s2_h2": "2. Tasso di weaponizzazione (campione &ge; {n} KEV)",
        "s2_sotto": "Il cluster \"pensaci due volte / patcha aggressivo\" &mdash; spesso "
                    "edge/appliance.",
        "s3_h2": "3. Trend: KEV aggiunte negli ultimi {m} mesi",
        "s3_sotto": "Chi \"scotta\" ora.",
        "s4_h2": "4. Dentro i vendor: quali prodotti",
        "s4_sotto": "Apri un vendor per vedere su quali prodotti cadono le sue KEV. Un tasso "
                    "alto concentrato su un solo prodotto e' un \"verifica QUEL prodotto, se lo "
                    "esponi\", non un giudizio sul vendor.",
        "s4_nota": "Nomi dei prodotti come li scrive CISA: lo stesso prodotto puo' comparire "
                   "con varianti (es. \"Confluence Server\" e \"Confluence Data Center and "
                   "Server\"). Per prodotto solo i conteggi, non un tasso: su poche falle una "
                   "percentuale sarebbe rumore.",
        "s5_h2": "5. Tutti i vendor",
        "s5_sotto": "Tutti i {n} vendor del catalogo, i piu' presenti prima. Cerca per nome o "
                    "prodotto; clicca un'intestazione per ordinare. <span class=\"cp\">*</span> "
                    "= campione piccolo (meno di {m} KEV): tasso poco significativo.",
        "cerca": "Cerca vendor o prodotto",
        "footer_nota": "Dati dal catalogo <strong>pubblico</strong> CISA KEV: una fotografia "
                       "alla data del catalogo. Il tasso di weaponizzazione e' <strong>una "
                       "lente</strong> per prioritizzare patch e perimetro, <strong>non</strong> "
                       "un giudizio sulla qualita' complessiva di un prodotto o di un'azienda. La "
                       "classificazione \"ransomware\" e' quella pubblicata da CISA "
                       "(knownRansomwareCampaignUse), non un'attribuzione dell'autore. I marchi "
                       "appartengono ai rispettivi titolari; nessuna affiliazione e' implicata.",
        "footer_gen": "Generato da <strong>KEVlar</strong> su dato pubblico CISA KEV",
        "autore": "Autore",
        "col_tasso": "Tasso", "col_recenti": f"Ultimi {MESI_TREND}m",
        "col_tasso_ransom": "Tasso ransomware", "col_kev_tot": "KEV totali",
        "col_prodotto_princ": "Prodotto principale", "col_prodotto_cisa": "Prodotto (nome CISA)",
        "grafico_aria": "Tasso di weaponizzazione ransomware per vendor",
        "cp_titolo": f"campione piccolo: meno di {MIN_KEV_RATIO} KEV",
        "campione_piccolo": "campione piccolo",
        "altri_prodotti": "altri {n} prodotti", "n_prodotti": "{n} prodotti",
        "tutte_su": "tutte su {p}", "per_lo_piu": "per lo piu' {p}",
        "pmi_h2": "Esempio: lo stack di una PMI italiana",
        "pmi_sotto": "Per ogni ruolo tipico di una piccola o media impresa, i vendor piu' "
                     "diffusi: quante falle sfruttate hanno (KEV) e quante finiscono in campagne "
                     "ransomware (tasso).",
        "pmi_top": "Oggi i tassi piu' alti, su campioni di almeno {n} KEV: {{top}}.".format(
            n=MIN_KEV_RATIO),
        "pmi_nota": "E' un esempio, non una statistica: non esiste una fonte pubblica sullo "
                    "stack medio delle PMI italiane. \"Non nel KEV\" = nessuna falla sfruttata "
                    "NOTA e tracciata da CISA: un buon segno, non una prova di sicurezza. "
                    "<span class=\"cp\">*</span> = campione piccolo (meno di {m} KEV). Per il "
                    "tuo stack reale usa \"Ti riguarda?\" qui sopra.".format(m=MIN_KEV_RATIO),
        "col_ruolo": "Ruolo", "col_vendor_tasso": "Vendor: KEV · tasso ransomware",
        "non_nel_kev": "non nel KEV",
        "js": {"vuoto": "Incolla i tuoi vendor per sapere quali compaiono nel catalogo CISA KEV.",
               "dei": "Dei ", "inseriti": " inseriti: ", "nelkev": " nel catalogo CISA KEV",
               "medio": " (tasso ransomware medio ", "tasso": "tasso",
               "cp": "campione piccolo", "nonkev": "Non nel KEV (nessun red flag): ",
               "di": " di ", "vendor": " vendor", "meno": "Mostra meno",
               "tutti": "Mostra tutti i "},
    },
    "en": {
        "lang": "en", "locale": "en_US", "base": "../", "url": SITE_URL + "en/",
        "titolo_og": "KEVlar — Vendor risk weighted by ransomware",
        "descrizione": "Vendor risk weighted by ransomware weaponization, from the public "
                       "CISA KEV catalog. TLP:CLEAR.",
        "og_alt": "KEVlar: vendor risk from the CISA KEV catalog, weighted by the ransomware "
                  "weaponization rate",
        "altra_lingua": '<a href="../" hreflang="it" lang="it">Versione italiana</a>',
        "intro": "Vendor risk weighted by ransomware, from the public <strong>CISA KEV</strong> "
                 "catalog. Catalog {ver} &middot; {data}.",
        "dati_aperti": "Open data",
        "stat_kev": "exploited vulnerabilities (KEV)",
        "stat_ransom": "weaponized by ransomware ({perc}%)",
        "stat_vendor": "distinct vendors",
        "callout": "<strong>How to read it.</strong> The KEV count alone is misleading: "
                   "ubiquitous products (Windows, Chrome, Linux) top the list because they are "
                   "more used and more scrutinized, not because they are worse. The signal that "
                   "should guide a choice is the <strong>weaponization rate</strong> (how many "
                   "exploited flaws end up weaponized) and the <strong>recent trend</strong>. A "
                   "high rate on a large sample = typically edge/appliance (VPN, firewall, "
                   "gateway, NAS): the preferred way in.",
        "filtro_h2": "Does it affect you?",
        "filtro_sotto": "Paste your vendors/technologies: you'll see which ones appear in the "
                        "CISA KEV and your stack's average ransomware rate.",
        "filtro_aria": "Your vendors, comma-separated",
        "filtro_nota": "Not in the KEV = no exploited vulnerability KNOWN and tracked by "
                       "CISA: a good sign, not proof of security.",
        "s1_h2": "1. Ransomware weaponization (main signal)",
        "s1_sotto": "Vendors whose exploited KEVs most often end up in ransomware campaigns.",
        "link_prodotti": "Which products?", "link_tutti": "All vendors",
        "s2_h2": "2. Weaponization rate (sample &ge; {n} KEVs)",
        "s2_sotto": "The \"think twice / patch aggressively\" cluster &mdash; often "
                    "edge/appliance.",
        "s3_h2": "3. Trend: KEVs added in the last {m} months",
        "s3_sotto": "Who is \"hot\" right now.",
        "s4_h2": "4. Inside the vendors: which products",
        "s4_sotto": "Open a vendor to see which products its KEVs fall on. A high rate "
                    "concentrated on one product means \"check THAT product, if you expose "
                    "it\", not a verdict on the vendor.",
        "s4_nota": "Product names as CISA writes them: the same product can appear with "
                   "variants (e.g. \"Confluence Server\" and \"Confluence Data Center and "
                   "Server\"). Per product only counts, no rate: on a few flaws a percentage "
                   "would be noise.",
        "s5_h2": "5. All vendors",
        "s5_sotto": "All {n} vendors in the catalog, most present first. Search by name or "
                    "product; click a header to sort. <span class=\"cp\">*</span> = small "
                    "sample (fewer than {m} KEVs): rate not very meaningful.",
        "cerca": "Search vendor or product",
        "footer_nota": "Data from the <strong>public</strong> CISA KEV catalog: a snapshot as "
                       "of the catalog date. The weaponization rate is <strong>a lens</strong> "
                       "to prioritize patching and perimeter, <strong>not</strong> a verdict on "
                       "the overall quality of a product or a company. The \"ransomware\" "
                       "classification is the one published by CISA "
                       "(knownRansomwareCampaignUse), not the author's attribution. Trademarks "
                       "belong to their respective owners; no affiliation is implied.",
        "footer_gen": "Generated by <strong>KEVlar</strong> from public CISA KEV data",
        "autore": "Author",
        "col_tasso": "Rate", "col_recenti": f"Last {MESI_TREND}m",
        "col_tasso_ransom": "Ransomware rate", "col_kev_tot": "Total KEVs",
        "col_prodotto_princ": "Main product", "col_prodotto_cisa": "Product (CISA name)",
        "grafico_aria": "Ransomware weaponization rate by vendor",
        "cp_titolo": f"small sample: fewer than {MIN_KEV_RATIO} KEVs",
        "campione_piccolo": "small sample",
        "altri_prodotti": "{n} other products", "n_prodotti": "{n} products",
        "tutte_su": "all on {p}", "per_lo_piu": "mostly {p}",
        "pmi_h2": "Example: a typical Italian SME stack",
        "pmi_sotto": "For each typical role in a small or mid-sized business, the most common "
                     "vendors: how many exploited flaws they have (KEV) and how many end up in "
                     "ransomware campaigns (rate).",
        "pmi_top": "Highest rates today, on samples of at least {n} KEVs: {{top}}.".format(
            n=MIN_KEV_RATIO),
        "pmi_nota": "This is an example, not a statistic: there is no public source on the "
                    "average stack of Italian SMEs. \"Not in the KEV\" = no exploited "
                    "vulnerability KNOWN and tracked by CISA: a good sign, not proof of "
                    "security. <span class=\"cp\">*</span> = small sample (fewer than {m} "
                    "KEVs). For your real stack use \"Does it affect you?\" above.".format(
                        m=MIN_KEV_RATIO),
        "col_ruolo": "Role", "col_vendor_tasso": "Vendor: KEVs · ransomware rate",
        "non_nel_kev": "not in the KEV",
        "js": {"vuoto": "Paste your vendors to see which ones appear in the CISA KEV catalog.",
               "dei": "Of the ", "inseriti": " entered: ", "nelkev": " in the CISA KEV catalog",
               "medio": " (average ransomware rate ", "tasso": "rate",
               "cp": "small sample", "nonkev": "Not in the KEV (no red flag): ",
               "di": " of ", "vendor": " vendors", "meno": "Show less",
               "tutti": "Show all "},
    },
}


def _meta_anteprima(T):
    """Tag per l'anteprima del link (Open Graph + Twitter/X) e la pagina gemella
    nell'altra lingua. Solo testi nostri e URL costanti: nessun dato esterno qui."""
    img = SITE_URL + OG_IMAGE
    altra = "en" if T["lang"] == "it" else "it"
    return "\n".join([
        f'<link rel="canonical" href="{T["url"]}">',
        f'<link rel="alternate" hreflang="it" href="{SITE_URL}">',
        f'<link rel="alternate" hreflang="en" href="{SITE_URL}en/">',
        f'<link rel="alternate" hreflang="x-default" href="{SITE_URL}en/">',
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="KEVlar">',
        f'<meta property="og:title" content="{_esc(T["titolo_og"])}">',
        f'<meta property="og:description" content="{_esc(T["descrizione"])}">',
        f'<meta property="og:url" content="{T["url"]}">',
        f'<meta property="og:locale" content="{T["locale"]}">',
        f'<meta property="og:locale:alternate" content="{TESTI[altra]["locale"]}">',
        f'<meta property="og:image" content="{img}">',
        '<meta property="og:image:type" content="image/png">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        f'<meta property="og:image:alt" content="{_esc(T["og_alt"])}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{_esc(T["titolo_og"])}">',
        f'<meta name="twitter:description" content="{_esc(T["descrizione"])}">',
        f'<meta name="twitter:image" content="{img}">',
    ])


def genera_html(agg, catalog_version="?", oggi=None, top=15, lang="it") -> str:
    """Pagina HTML self-contained (stessi dati di genera_report), in italiano o in
    inglese: stessa struttura, cambiano solo i testi. Niente build, niente
    dipendenze: pronta per GitHub Pages. La versione "en" sta in en/index.html,
    quindi i suoi link ai dati aperti salgono di un livello (T["base"])."""
    T = TESTI[lang]
    oggi = oggi or datetime.date.today()
    totale = sum(d["kev"] for d in agg.values())
    tot_ransom = sum(d["ransomware"] for d in agg.values())
    perc = int(round(tot_ransom / totale * 100)) if totale else 0

    t1 = _tabella_html(
        [(vd, d["kev"], d["ransomware"], f"{_pct(d)}%", d["recenti"])
         for vd, d in classifica_ransomware(agg, top)],
        ["Vendor", "KEV", "Ransomware", T["col_tasso"], T["col_recenti"]])
    t2 = _tabella_html(
        [(vd, d["kev"], f"{_pct(d)}%")
         for vd, d in classifica_tasso(agg, top=top)],
        ["Vendor", "KEV", T["col_tasso_ransom"]])
    t3 = _tabella_html(
        [(vd, d["recenti"], d["kev"]) for vd, d in classifica_recenti(agg, top)],
        ["Vendor", T["col_recenti"], T["col_kev_tot"]])
    grafico = _grafico_tasso_svg(agg, top, lang=lang)
    prodotti = _dettaglio_prodotti_html(agg, top, lang=lang)
    pmi_frase, pmi_tabella = _stack_pmi_html(agg, lang)
    sezione_prodotti = f"""
<h2 id="prodotti">{T["s4_h2"]}</h2>
<p class="sotto">{T["s4_sotto"]}</p>
{prodotti}
<p class="note">{T["s4_nota"]}</p>
""" if prodotti else ""
    link_prodotti = (f'<a href="#prodotti">{T["link_prodotti"]}</a> &middot; '
                     if prodotti else "")
    # Tutti i vendor: ricerca e pulsante "mostra tutti" li crea lo script (il box
    # di ricerca parte hidden): senza JS si vede la tabella intera, mai un
    # controllo che non funziona.
    sezione_tutti = f"""
<h2 id="tutti">{T["s5_h2"]}</h2>
<p class="sotto">{T["s5_sotto"].format(n=len(agg), m=MIN_KEV_RATIO)}</p>
<div id="tv-cerca" class="tv-cerca" hidden><input id="tv-in" type="search" maxlength="64"
 placeholder="{T["cerca"]}" aria-label="{T["cerca"]}" aria-controls="tv-tab"
 autocomplete="off" spellcheck="false"> <span id="tv-n" class="kp-meta" aria-live="polite"></span></div>
{_tabella_tutti_html(agg, lang)}
"""

    # Riquadro "Ti riguarda?": tutti i vendor (non solo i top) finiscono in un
    # array JS, cosi' il filtro risponde per qualunque vendor l'utente digiti,
    # anche quelli assenti dal KEV. Lo script e' permesso in CSP SOLO col suo
    # hash sha256, calcolato qui sul testo esatto (dati e testi inclusi): se
    # cambia, si ricalcola da solo. Niente 'unsafe-inline' per gli script. Il 4o
    # campo e' il prodotto dominante ("tutte su TeamCity"), lo stesso di --stack.
    kev_lista = [[vd, d["kev"], _pct(d), _nota_prodotto(d, lang)]
                 for vd, d in sorted(agg.items(), key=lambda kv: -kv[1]["kev"])]
    testi_js = _json_per_script(T["js"])
    script = ("(function(){var K=" + _json_per_script(kev_lista) + ";var L=" + testi_js
              + ";" + _JS_FILTRO_BODY + "})();"
              + "(function(){var L=" + testi_js + ";" + _JS_TABELLE_BODY + "})();")
    # L'hash si calcola DOPO, sul testo esatto che finisce nella pagina.
    sha = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    csp = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-"
           + sha + "'; object-src 'none'; base-uri 'none'; form-action 'none'")
    b = T["base"]

    return f"""<!doctype html>
<html lang="{T["lang"]}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KEVlar - Vendor Risk</title>
<meta name="description" content="{_esc(T["descrizione"])}">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
{_meta_anteprima(T)}
<style>{_HTML_CSS}</style>
</head>
<body>
<div class="wrap">
<div class="tlp">TLP:CLEAR &middot; {T["altra_lingua"]}</div>
<h1>KEVlar &mdash; Vendor Risk</h1>
<p class="sotto">{T["intro"].format(ver=_esc(catalog_version), data=oggi.strftime('%Y-%m-%d'))}
{T["dati_aperti"]}: <a href="{b}vendor_risk_latest.json" type="application/json">JSON</a> &middot;
<a href="{b}vendor_risk_latest.csv" type="text/csv">CSV</a>.</p>

<div class="stat">
  <div><b>{totale}</b>{T["stat_kev"]}</div>
  <div><b>{tot_ransom}</b>{T["stat_ransom"].format(perc=perc)}</div>
  <div><b>{len(agg)}</b>{T["stat_vendor"]}</div>
</div>

<div class="callout">
{T["callout"]}
</div>

<h2>{T["filtro_h2"]}</h2>
<p class="sotto">{T["filtro_sotto"]}</p>
<input id="kv-in" type="text" maxlength="2000" placeholder="Fortinet, Microsoft, VMware"
 autocomplete="off" spellcheck="false" aria-label="{T["filtro_aria"]}">
<div id="kv-out" class="kv-out"></div>
<p class="note">{T["filtro_nota"]}</p>

<h2 id="pmi">{T["pmi_h2"]}</h2>
<p class="sotto">{T["pmi_sotto"]}</p>
{f'<p class="callout">{pmi_frase}</p>' if pmi_frase else ''}
{pmi_tabella}
<p class="note">{T["pmi_nota"]}</p>

<h2>{T["s1_h2"]}</h2>
<p class="sotto">{T["s1_sotto"]}
{link_prodotti}<a href="#tutti">{T["link_tutti"]}</a></p>
{t1}

<h2>{T["s2_h2"].format(n=MIN_KEV_RATIO)}</h2>
<p class="sotto">{T["s2_sotto"]}</p>
{grafico}
{t2}

<h2>{T["s3_h2"].format(m=MESI_TREND)}</h2>
<p class="sotto">{T["s3_sotto"]}</p>
{t3}
{sezione_prodotti}
{sezione_tutti}
<footer>
<p class="note">{T["footer_nota"]}</p>
<p>{T["footer_gen"]} &middot;
<a href="https://github.com/aetheria-research/kevlar">github.com/aetheria-research/kevlar</a>
&middot; {T["autore"]}: Manuel Carletti.</p>
<div class="tlp">TLP:CLEAR</div>
</footer>
</div>
<script>{script}</script>
</body>
</html>
"""


# Versione del formato di JSON e CSV pubblici (dati aperti / API). Si alza
# solo se un campo esistente cambia nome o significato; aggiungerne e' compatibile.
SCHEMA_VERSION = 1
CAMPI_VENDOR = ["vendor", "kev", "ransomware", "ratio", "tasso_percento", "recenti",
                "prodotto_principale", "prodotto_principale_kev"]


def _righe_vendor(agg):
    """Una riga per vendor, in ordine stabile (piu' KEV prima, poi per nome):
    la stessa per JSON e CSV. tasso_percento e' lo stesso numero della pagina."""
    righe = []
    for vd, d in sorted(agg.items(), key=lambda kv: (-kv[1]["kev"], kv[0])):
        pn, pc = d["prodotti"].most_common(1)[0] if d.get("prodotti") else ("", 0)
        righe.append({"vendor": vd, "kev": d["kev"], "ransomware": d["ransomware"],
                      "ratio": d["ratio"], "tasso_percento": _pct(d),
                      "recenti": d["recenti"], "prodotto_principale": pn,
                      "prodotto_principale_kev": pc})
    return righe


def snapshot(agg, catalog_version="?", oggi=None) -> dict:
    """Forma serializzabile (JSON) con tutti i vendor e i metadati del catalogo."""
    oggi = oggi or datetime.date.today()
    return {
        "schema_version": SCHEMA_VERSION,
        "generato": oggi.isoformat(),
        "fonte": CISA_KEV_URL,
        "catalog_version": catalog_version,
        "totale_kev": sum(d["kev"] for d in agg.values()),
        "tot_ransomware": sum(d["ransomware"] for d in agg.values()),
        "mesi_trend": MESI_TREND,
        "min_kev_ratio": MIN_KEV_RATIO,
        "vendor": _righe_vendor(agg),
    }


def _cella_csv(x):
    """Neutralizza la formula injection: un testo che inizia con = + - @ (o tab,
    CR, LF) verrebbe eseguito come formula da Excel/LibreOffice. Prefisso ' (la
    contromisura OWASP): la cella resta testo. I numeri passano invariati."""
    if isinstance(x, str) and x[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + x
    return x


def genera_csv(agg) -> str:
    """CSV (UTF-8, virgola, intestazione) con le stesse righe e colonne del JSON.
    Le virgolette/virgole nei nomi le gestisce il modulo csv (RFC 4180)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CAMPI_VENDOR, lineterminator="\n")
    w.writeheader()
    for r in _righe_vendor(agg):
        w.writerow({k: _cella_csv(v) for k, v in r.items()})
    return buf.getvalue()


def valuta_stack(agg, vendors):
    """Dato lo stack dell'utente (lista di vendor), ritorna quali compaiono nel
    KEV (con kev/ransomware/tasso) e quali no. Match 'morbido' (nome parziale),
    coerente col filtro 'ti riguarda?' della pagina: un termine aggancia il
    vendor col tasso piu' alto fra quelli che combaciano. Niente da inventare:
    chi non c'e' finisce in 'assenti' (nessun red flag, non prova di sicurezza)."""
    coppie = [(vd.lower(), vd, d) for vd, d in agg.items()]
    trovati, assenti, somma = [], [], 0.0
    for raw in vendors:
        t = raw.strip()
        tl = t.lower()
        if not tl:
            continue
        best = None
        for vdl, vd, d in coppie:
            if vdl in tl or tl in vdl:
                if best is None or d["ratio"] > best[2]["ratio"]:
                    best = (vdl, vd, d)
        if best:
            trovati.append((t, best[1], best[2]))
            somma += best[2]["ratio"]
        else:
            assenti.append(t)
    tasso = round(somma / len(trovati), 3) if trovati else 0.0
    return {"trovati": trovati, "assenti": assenti, "tasso_medio": tasso}


def report_stack(ris) -> str:
    """Rende leggibile il risultato di valuta_stack (per il terminale). Onesto
    sul campione: un tasso su poche KEV (es. 4/4 = 100%) e' segnalato come poco
    significativo - la stessa cautela del filtro >=10 della classifica. E mostra
    il prodotto dominante, cosi' "JetBrains 100%" si legge "tutte su TeamCity"."""
    n = len(ris["trovati"]) + len(ris["assenti"])
    out = [f"Il tuo stack: {len(ris['trovati'])}/{n} vendor nel CISA KEV "
           f"(tasso ransomware medio {int(round(ris['tasso_medio'] * 100))}%)."]
    piccoli = 0
    for _, vd, d in sorted(ris["trovati"], key=lambda x: -x[2]["ratio"]):
        dominante = _nota_prodotto(d)
        pezzo = f" - {dominante}" if dominante else ""
        nota = ""
        if d["kev"] < MIN_KEV_RATIO:
            piccoli += 1
            nota = f"  [campione piccolo: {d['kev']} KEV, tasso poco significativo]"
        out.append(f"  [{_pct(d):>3}%] {vd}{pezzo}  "
                   f"({d['ransomware']}/{d['kev']} KEV armate){nota}")
    if piccoli:
        out.append(f"  Nota: {piccoli} con meno di {MIN_KEV_RATIO} KEV. Un tasso su "
                   f"pochi casi (es. 4/4 = 100%) non e' un giudizio robusto sul vendor: "
                   f"e' un 'verifica QUEL prodotto, se lo esponi'.")
    if ris["assenti"]:
        out.append(f"  Non nel KEV (nessun red flag): {', '.join(ris['assenti'])}")
    return "\n".join(out)


def _leggi_stack(valore):
    """--stack accetta un file (un vendor per riga o separati da virgola) oppure
    direttamente una lista separata da virgola."""
    import re as _re
    p = Path(valore)
    testo = p.read_text(encoding="utf-8") if p.is_file() else valore
    return [s for s in _re.split(r"[,\n]", testo) if s.strip()]


def scrivi_report(path_kev, output_dir=OUTPUT_DIR, oggi=None, html_path=None):
    """Scrive report .md + snapshot .json + pagina HTML. html_path sovrascrive il
    percorso HTML (default: <output_dir>/index.html, comodo per GitHub Pages)."""
    oggi = oggi or datetime.date.today()
    vulns, ver = carica_kev(path_kev)
    if not vulns:
        # Meglio fallire che pubblicare una dashboard a zero: il workflow si
        # ferma, online resta la pagina buona e GitHub manda la mail d'errore.
        raise ValueError(f"catalogo vuoto o illeggibile ({path_kev}): "
                         "non genero una pagina vuota")
    _verifica_campo_ransomware(vulns)  # anche per la cache e per --file
    agg = aggrega_vendor(vulns, oggi=oggi)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / f"vendor_risk_{oggi.strftime('%Y-%m')}.md"
    out.write_text(genera_report(agg, catalog_version=ver, oggi=oggi), encoding="utf-8")
    (output_dir / "vendor_risk_latest.json").write_text(
        json.dumps(snapshot(agg, ver, oggi), ensure_ascii=False, indent=2),
        encoding="utf-8")
    (output_dir / "vendor_risk_latest.csv").write_text(genera_csv(agg), encoding="utf-8",
                                                       newline="")
    html_out = Path(html_path) if html_path else (output_dir / "index.html")
    html_out.parent.mkdir(parents=True, exist_ok=True)
    html_out.write_text(genera_html(agg, catalog_version=ver, oggi=oggi), encoding="utf-8")
    # Versione inglese accanto: <cartella della pagina>/en/index.html
    html_en = html_out.parent / "en" / "index.html"
    html_en.parent.mkdir(parents=True, exist_ok=True)
    html_en.write_text(genera_html(agg, catalog_version=ver, oggi=oggi, lang="en"),
                       encoding="utf-8")
    # Immagine dell'anteprima dei link, statica, copiata dal repo accanto alla pagina
    if (ASSETS_DIR / OG_IMAGE).is_file():
        shutil.copyfile(ASSETS_DIR / OG_IMAGE, html_out.parent / OG_IMAGE)
    return out


def main():
    ap = argparse.ArgumentParser(description="KEVlar - vendor risk da CISA KEV.")
    ap.add_argument("--file", help="usa un catalogo KEV locale invece di scaricarlo")
    ap.add_argument("--out", default=str(OUTPUT_DIR), help="cartella di output")
    ap.add_argument("--html", help="percorso del file HTML (default: <out>/index.html)")
    ap.add_argument("--stack", help="i TUOI vendor (lista separata da virgola o file): "
                    "stampa quali sono nel KEV e il tasso, senza generare il report")
    ap.add_argument("--no-download", action="store_true",
                    help="non scaricare: usa la cache locale se presente")
    args = ap.parse_args()
    try:
        _esegui(args)
    except (OSError, ValueError) as e:  # rete, file, catalogo anomalo
        raise SystemExit(f"KEVlar: {e}")  # messaggio chiaro, exit code 1


def _esegui(args):
    if args.file:
        kev_path = Path(args.file)
    elif args.no_download and CACHE_PATH.exists():
        kev_path = CACHE_PATH
    else:
        print("Scarico il catalogo CISA KEV (dato pubblico)...")
        kev_path = scarica_kev()

    # Modalita' --stack: query focalizzata sul tuo parco tecnologico, niente
    # file di output (e' una consultazione, non una pubblicazione).
    if args.stack:
        vulns, ver = carica_kev(kev_path)
        agg = aggrega_vendor(vulns)
        print(report_stack(valuta_stack(agg, _leggi_stack(args.stack))))
        return

    out = scrivi_report(kev_path, args.out, html_path=args.html)
    html_out = Path(args.html) if args.html else Path(args.out) / "index.html"
    print(f"  report:   {out}")
    print(f"  snapshot: {Path(args.out) / 'vendor_risk_latest.json'}")
    print(f"  csv:      {Path(args.out) / 'vendor_risk_latest.csv'}")
    print(f"  html:     {html_out}")
    print(f"  html en:  {html_out.parent / 'en' / 'index.html'}")


if __name__ == "__main__":
    main()
