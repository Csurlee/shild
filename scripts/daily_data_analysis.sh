#!/usr/bin/env bash
# Scheduled qualitative review of the day's shadow data by the Devin CLI,
# installed as a local cron job (it needs the real, local
# data/shadow_decisions.jsonl). scripts/daily_data_summary.py does the data
# crunching in plain Python; scripts/devin_report.py asks Devin, with every
# tool denied, to judge which hosts deserve a human's look.
set -uo pipefail

SHILD_PY="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$SHILD_PY/runtime/daily_checkin.log"
OUT_DIR="$SHILD_PY/runtime/daily_analysis"
DATE_TAG=$(date -u +'%Y-%m-%d')
SUMMARY_JSON="$OUT_DIR/${DATE_TAG}-summary.json"
REPORT_MD="$OUT_DIR/${DATE_TAG}-report.md"

log() { echo "$(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >> "$LOG"; }

mkdir -p "$OUT_DIR"
cd "$SHILD_PY" || exit 1
source .venv/bin/activate

log "=== daily data analysis start ==="

python scripts/daily_data_summary.py --data data/shadow_decisions.jsonl \
    --hours 24 --out "$SUMMARY_JSON" >> "$LOG" 2>&1

python scripts/devin_report.py --summary "$SUMMARY_JSON" --report "$REPORT_MD" \
    --date "$DATE_TAG" >> "$LOG" 2>&1
REPORT_EXIT=$?

if [ -f "$REPORT_MD" ]; then
    log "Report written: $REPORT_MD"
else
    log "WARNING: devin_report.py exited $REPORT_EXIT but $REPORT_MD was not created -- see log above for details"
fi

log "=== daily data analysis end ==="
