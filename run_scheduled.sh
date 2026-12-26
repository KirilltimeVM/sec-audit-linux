#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="$PROJECT_DIR/reports"
ARCHIVE_DIR="$PROJECT_DIR/archives"

mkdir -p "$REPORT_DIR" "$ARCHIVE_DIR"

python3 "$PROJECT_DIR/audit.py" --output-dir "$REPORT_DIR"

# Архивируем старые отчеты старше 7 дней в tar.gz
OLD_FILES=$(find "$REPORT_DIR" -maxdepth 1 -type f \( -name "audit_report_*.md" -o -name "audit_report_*.json" \) -mtime +7)
if [ -n "$OLD_FILES" ]; then
  ARCHIVE_NAME="$ARCHIVE_DIR/reports_$(date +%Y%m%d_%H%M%S).tar.gz"
  echo "$OLD_FILES" | tar -czf "$ARCHIVE_NAME" -T -
  echo "$OLD_FILES" | xargs -r rm -f
  echo "Старые отчеты заархивированы: $ARCHIVE_NAME"
fi
