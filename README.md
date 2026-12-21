# Sony PTZ IP-Setup Tool (macOS)

Nachbau von Sonys „RM-IP Setup Tool“ (Windows, v1.2.0.0) für macOS: findet Sony-Kameras mit VISCA over IP
(SRG-X400, SRG-X120, BRC-X400 …) und die Controller RM-IP10 / RM-IP500 im Netz und richtet sie ein.

## Starten
1. Repo klonen oder über **Code → Download ZIP** herunterladen und entpacken:
   `git clone https://github.com/Intracy/Sony-PTZ-IP-Setup-Tool.git`
2. Doppelklick auf **„RM-IP Setup Tool.command“**.
   Beim ersten Mal blockiert macOS die Datei evtl.: Rechtsklick → **Öffnen** → **Öffnen**.
3. Die Oberfläche öffnet sich im Browser und sucht sofort nach Geräten.

Alternativ im Terminal: `python3 rmip_setup.py`

Wenn macOS fragt, ob Python/Terminal **eingehende Verbindungen** annehmen oder auf das **lokale Netzwerk**
zugreifen darf: erlauben. Ohne das kommen die Antworten der Kameras nicht an.

## Funktionen (wie im Original)
| Original | Hier |
|---|---|
| Camera List / Controller List, Refresh | Reiter „Kameras“ / „Controller“, *Aktualisieren* |
| IP assign (Name, IP, Maske, Gateway direkt bearbeiten) | Felder in der Tabelle bearbeiten, *Übernehmen* |
| Auto IP Setup | *Auto-IP…* (Bereich, optional nur markierte, Maske/Gateway) |
| Camera Table: Refresh, Auto assign (Name-Reihenfolge / IP-Bereich), Copy, Clear, Apply, Filter „Unused“ | Reiter „Kameratabelle“ |
| File → Import / Export (CSV) | *CSV-Import* / *CSV-Export* (gleiches Format wie das Original) |

Zusätzlich: Link zur Web-Oberfläche jeder Kamera, Hell-/Dunkelmodus, Terminal-Befehle.

## Kameras in einem anderen Netz (neu in 1.1)
Typischer Fall: Der Mac hängt per WLAN im Büro-Netz, die Kameras am Switch im Netz 10.10.10.x.

1. LAN-Kabel vom Mac zum Kamera-Switch stecken (WLAN darf an bleiben).
2. Reiter **Netzwerk** → „Mit dem Kamera-Netz verbinden“: den LAN-Anschluss wählen (wird meist automatisch
   erkannt), eine freie IP im Kamera-Netz eintragen (z. B. 10.10.10.250 / 255.255.255.0) →
   **IP hinzufügen & suchen**. macOS fragt einmal nach deinem Mac-Passwort.
3. Die Suche läuft danach über WLAN und LAN gleichzeitig. Oben unter „Suchen über“ kannst du Anschlüsse
   per Klick ab- und zuschalten.

Die zusätzliche IP ist **temporär**: Sie verschwindet beim Abziehen des Kabels, beim Neustart oder mit
„Entfernen“. Einen Router trägt das Tool nicht ein – das Internet läuft weiter übers WLAN. Vorher prüft
das Tool per Ping, ob die Adresse schon belegt ist.

**Gezielt suchen:** Oben rechts eine IP, einen Bereich oder ein Netz eintragen, z. B. `10.10.10.16`,
`10.10.10.1-50` oder `10.10.10.0/24`. Das Tool fragt diese Adressen dann direkt an (zusätzlich zum
Broadcast). Das funktioniert auch über einen Router hinweg – vorausgesetzt, die Kamera antwortet auf
Direktanfragen und kennt über ihr Gateway den Weg zurück zum Mac. Das ist nicht bei jeder Kamera
garantiert; der sichere Weg ist die temporäre IP am LAN-Anschluss.

## PTZOptics SUPERJOY und andere Fremdgeräte (neu in 1.2)
Der PTZOptics SUPERJOY spricht das Sony-Suchprotokoll nicht und hat keine eigene Netzwerk-Suche. Das Tool
erkennt ihn deshalb an seiner **Web-Oberfläche** (HTTP auf Port 80, Seiten `/` und `/devices.html`).
Weil das normales HTTP ist, klappt das auch über einen Router hinweg.

- **Im eigenen Netz** (z. B. 192.168.0.x) wird das bei jedem „Aktualisieren“ automatisch mitgesucht;
  angezeigt werden dort nur erkannte Geräte (SUPERJOY, PT-JOY-G4, PTZOptics-Kameras, Sony-Kameras und
  -Controller über ihre Weboberfläche).
- **In einem anderen Netz:** oben bei „Gezielt“ die IP eintragen, z. B. `10.10.10.17`, und
  **immer mitsuchen** anhaken – dann taucht der Controller bei jeder Suche im Reiter „Controller“ auf.
  Bei gezielter Suche wird jedes Gerät angezeigt, das eine Web-Oberfläche hat.
- Solche Geräte sind mit **„nur über die Web-Oberfläche erkannt“** markiert. IP und Name lassen sich dort
  nicht über das Tool ändern (das geht nur über die Web-Oberfläche des Geräts); der Link führt direkt hin.
- Hilfreich zur Fehlersuche: Eine Sony-Kamera, die zwar eine Web-Oberfläche hat, aber nicht auf die
  Sony-Suche antwortet, liegt meist in einem anderen Netz als der Mac.
- Abschalten: Reiter „Netzwerk“ → Häkchen „Auch Geräte über ihre Web-Oberfläche erkennen“, bzw. `--no-web`.

## Terminal
```
python3 rmip_setup.py --scan                       # nur suchen
python3 rmip_setup.py --set <MAC> <IP> <Maske> <Gateway> <Name>
python3 rmip_setup.py --interface en7              # nur einen bestimmten Anschluss verwenden
python3 rmip_setup.py --list-interfaces            # Netzwerkanschlüsse anzeigen
python3 rmip_setup.py --find 10.10.10.0/24         # gezielt suchen (IP, Bereich oder Netz)
python3 rmip_setup.py --find 10.10.10.17           # z. B. den SUPERJOY-Controller
python3 rmip_setup.py --scan --no-web              # nur Sony-Suchprotokoll, ohne Web-Erkennung
python3 rmip_setup.py --add-ip en7 10.10.10.250 255.255.255.0   # temporäre IP setzen
python3 rmip_setup.py --remove-ip en7 10.10.10.250              # und wieder entfernen
python3 rmip_setup.py --simulate                   # Demo ohne Hardware
python3 rmip_setup.py -v --scan                    # Pakete mitloggen (Fehlersuche)
```

## Wenn nichts gefunden wird
- Mac und Kamera müssen im **selben Netzwerksegment** hängen (gleicher Switch, kein Router dazwischen).
  Das IP-Subnetz darf unterschiedlich sein, die Suche läuft per Broadcast.
- Die SRG-X400 braucht **PoE+** (802.3at) oder das Netzteil.
- VPNs können Broadcasts schlucken: kurz trennen.
- Bei mehreren Netzwerkkarten (WLAN + USB-Ethernet) wird auf allen gesucht; gezielt mit `--interface enX`.

## Hinweise
- Nur Python 3.8+ nötig, keine Zusatzpakete. Die Oberfläche läuft nur lokal (127.0.0.1).
- Das Protokoll (UDP 52380, `ENQ:network`, `MAC:/IPADR:/MASK:/GATEWAY:/NAME:`, `ENQ:camtable1–4` …) wurde aus dem
  Original-Programm gelesen und ist in [`docs/PROTOKOLL.md`](docs/PROTOKOLL.md) mit Fundstellen dokumentiert. Es ist kein Sony-Code enthalten.
- Name: max. 8 Zeichen, ohne `:` `"` `,` – wie im Original.
- DHCP lässt sich wie im Original nicht über dieses Tool einschalten (nur im Kameramenü bzw. in der Web-Oberfläche).

## Entwicklung & Tests
Ohne Hardware testen:
```
python3 rmip_setup.py --simulate                 # Oberfläche mit simulierten Geräten
python3 tests/fake_devices.py                     # echte UDP-Gegenstelle auf Port 52380 (Linux/macOS)
python3 rmip_setup.py --scan                      # in einem zweiten Terminal
```
`BCAST=1 python3 tests/fake_devices.py` lässt die Fake-Geräte per Broadcast antworten.

## Rechtliches
Kein offizielles Sony-Produkt und nicht mit Sony verbunden. „Sony“, „RM-IP“, „SRG“ und „BRC“ sind Marken der
Sony Group Corporation. Das Repository enthält weder das Original-Programm noch Code daraus; es implementiert
das Netzwerkprotokoll zur Interoperabilität mit eigener Hardware neu.
