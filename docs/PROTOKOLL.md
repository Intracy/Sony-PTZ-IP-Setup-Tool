# Sony RM-IP Setup Tool 1.2.0.0 – Protokoll (aus RM-IPSetupTool.exe gelesen)

Alle Adressen = Image-VAs in RM-IPSetupTool.exe (PE32, MFC, Image Base 0x400000).
Quelle: Disassembly mit capstone, Strings mit `strings`.

## Transport
- UDP, Ziel 255.255.255.255:52380 (`push 0xcc9c` → htons @0x425073, inet_addr("255.255.255.255") @0x425061)
- SO_BROADCAST=1 (setsockopt 0x20 @0x4250a1), Puffer 0x32000, IP_TTL=64 (@0x425180)
- Lokaler Socket: bind INADDR_ANY, Port 0 (ephemeral) @0x4251f6 → Antwort geht an den Quellport
- Ein Paket = 0x02 · Feld · 0xFF · Feld · 0xFF … · 0x03, Felder ASCII `KEY:VALUE`

## Nachrichten
| Zweck | Inhalt | Beleg |
|---|---|---|
| Netzwerk-Abfrage | `ENQ:network` | Builder @0x404010 |
| Netzwerk setzen | `MAC:<mac>` `IPADR:<ip>` `MASK:<mask>` `GATEWAY:<gw>` `NAME:<name>` | Builder @0x404120 |
| Antwort Abfrage | `MAC:` `INFO:network` `MODEL:` `SOFTVERSION:` `IPADR:` `MASK:` `GATEWAY:` `NAME:` `WRITE:on/off` | Debug-Generator @0x425590, Parser @0x427710 (Suche per strstr) |
| Bestätigung | `ACK:<mac 17 Zeichen>` / `NAK:<mac>` | Mid(5,17) @0x426814 |
| Kameratabelle lesen | `ENQ:camtable1` … `ENQ:camtable4` (Schleife bis 4 @0x419116) | @0x418f20 |
| Antwort Tabelle | `MAC:<controller>` `INFO:camtableN` `CAMnnn:<mac>:<ip>:<name>` …, leer = `CAMnnn:::` | Generator @0x425d0d |
| Kameratabelle setzen | `MAC:<controller>` + bis zu 28 × `CAMnnn:<mac>:<ip>:<name>` | @0x41b3b0, Limit `cmp edx,0x1c` @0x41bc35 |

MODEL: `IPCARD` = Kamera, `CONTROLLER` = RM-IP10 (112 Plätze, Gruppen à 7), `RM-IP500` = RM-IP500 (100 Plätze, Gruppen à 10) – @0x418beb–0x418c1f.
`WRITE:off` = Konfiguration schreibgeschützt.
Name: max. 8 Zeichen, ASCII 0x20–0x7E ohne `:` `"` `,` (@0x422d2c–0x422d8c).
Timeouts (INI-Defaults @0x40627b): NetworkInq 5000 ms, CameraTableInq 2000 ms, CameraTableSet 10000 ms (+ WaitTime 5000 ms).
CSV-Köpfe: `Camera Name,MAC Address,IP Address,Subnet Mask,Gateway address,Version`,
`Controller Name,…`, `;Group No-Camera No,Camera Name,MAC Address,IP Address,Subnet Mask`.

Nicht geprüft (abgeleitet): ob das Original beim Setzen der Tabelle auch leere Plätze mitschickt –
die Mac-Version schickt alle Plätze, leere als `CAMnnn:::`.
