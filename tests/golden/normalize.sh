#!/bin/bash
# tests/golden/normalize.sh — stdin to stdout: replace what differs between two runs
# of the same scenario (times, keys, serials, versions) with fixed placeholders.
# Whitespace is kept: alignment is part of the human-readable contract, so values
# that change width are replaced by placeholders of their own.
#
# Hex patterns (fingerprints, serials) run before any date/timestamp pattern: a
# serial that happens to start with enough plain digits (any hex digit has a
# 10-in-16 chance of being 0-9) can otherwise match a date-shaped pattern
# first, consuming a prefix of it and leaving the rest unmatched.

LC_ALL=C sed -E \
  -e 's/\x1b\[[0-9;]*m//g' \
  -e 's/ca v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?/ca v<VERSION>/g' \
  -e 's/"version": ?"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?"/"version":"<VERSION>"/g' \
  -e 's/version="[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?"/version="<VERSION>"/g' \
  -e 's/[0-9]+\.[0-9]+\.[0-9]+\+[0-9a-f]{8}/<AGENT>/g' \
  -e 's/SHA256:[A-Za-z0-9+\/]{43}=?/SHA256:<FP>/g' \
  -e 's/([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}/<FP-HEX>/g' \
  -e 's/\b[0-9a-f]{64}\b/<HEX64>/g' \
  -e 's/\b[0-9A-Fa-f]{20,40}\b/<SERIAL>/g' \
  -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})/<TS>/g' \
  -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}(:[0-9]{2})?( UTC)?/<DATETIME>/g' \
  -e 's/[0-9]{4}-?[0-9]{2}-?[0-9]{2}T?[0-9]{6}Z?/<STAMP>/g' \
  -e 's/[0-9]{2}:[0-9]{2}(:[0-9]{2})? UTC/<TIME> UTC/g' \
  -e 's/[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4} GMT/<DATE>/g' \
  -e 's/bootstrap-[0-9a-f]{8}/bootstrap-<ID>/g' \
  -e 's/AAAA[A-Za-z0-9+\/]{40,}={0,2}/<PUBKEY>/g' \
  -e 's/\b(1[6-9]|2[0-9])[0-9]{8}(\.[0-9]+)?\b/<EPOCH>/g' \
  -e 's/ca-[0-9]{8}\.cabackup/ca-<YYYYMMDD>.cabackup/g' \
  -e 's/\b[0-9]{1,4}h\b/<N>h/g' \
  -e 's/\bin [0-9]+d\b/in <N>d/g' \
  -e 's/\b[0-9]+ (minute|hour|day)\(s\) ago/<N> \1(s) ago/g' \
  -e 's/valid for [0-9]+ days/valid for <N> days/g' \
  -e 's/[0-9]+ MB free/<N> MB free/g' \
  -e 's/clock [+-][0-9]+s/clock <SKEW>s/g' \
  -e 's/clock within [0-9]+s/clock within <SKEW>s/g' \
  -e 's/"(hours_left|days_left|left_h|clock_skew_s|duration_s|age_s|heartbeat_age_s)": ?-?[0-9]+/"\1":<N>/g'
