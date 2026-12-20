#!/bin/bash
# Doppelklick startet das RM-IP Setup Tool für Mac im Browser.
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 fehlt. Bitte im Terminal 'xcode-select --install' ausführen und danach erneut starten."
  read -n 1 -s -r -p "Taste drücken zum Schließen …"
  exit 1
fi
exec python3 rmip_setup.py "$@"
