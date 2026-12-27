#!/bin/sh
# IPIN public 443 self-check (read-only, changes nothing).
# Run on the Aliyun HQ host. Exit 0 = DNS ready (or already enabled),
# exit 2 = DNS blocker, exit 3 = other blocker.
# Enable step (after DNS exists): /opt/ipin/enable-public-443.sh
set -u
DOMAIN=${IPIN_DOMAIN:-ipin.yaoyaoai.top}
EXPECT_IP=${IPIN_EXPECT_IP:-hq.example.com}  # set IPIN_EXPECT_IP to your HQ IP
GATEWAY=${IPIN_GATEWAY:-http://127.0.0.1:8443/health}
BLOCK_SRC=/etc/nginx/sites-available/ipin-yaoyaoai
BLOCK_DST=/etc/nginx/sites-enabled/ipin-yaoyaoai
CERT=/opt/acme/data/ipin.yaoyaoai.top_ecc/fullchain.cer
rc=0

echo "== IPIN public 443 self-check $(date '+%Y-%m-%d %H:%M:%S %Z') =="

echo "-- DNS $DOMAIN (expect A $EXPECT_IP)"
RESOLVED=$(getent hosts "$DOMAIN" 2>/dev/null | awk '{print $1}' | head -1)
echo "system resolver: ${RESOLVED:-<no record>}"
if command -v curl >/dev/null 2>&1; then
  DOH=$(curl -s -m 8 "https://dns.google/resolve?name=$DOMAIN&type=A" 2>/dev/null | head -c 400)
  echo "dns.google DoH: ${DOH:-<unreachable>}"
fi
if [ "$RESOLVED" != "$EXPECT_IP" ]; then
  echo "BLOCKER: DNS A record missing or wrong. Add in Aliyun DNS console:"
  echo "  host=ipin type=A value=$EXPECT_IP TTL=600, then re-run this check."
  echo "  Do not issue a cert or enable the nginx block before DNS resolves."
  rc=2
else
  echo "DNS OK"
fi

echo "-- local gateway $GATEWAY"
if command -v curl >/dev/null 2>&1; then
  BODY=$(curl -s -m 5 "$GATEWAY" 2>/dev/null)
  echo "${BODY:-<no response>}"
  case "$BODY" in *'"status": "ok"'*|*'"status":"ok"'*) echo "gateway OK" ;;
    *) echo "BLOCKER: gateway not healthy on 127.0.0.1:8443"; [ "$rc" = 0 ] && rc=3 ;;
  esac
fi

echo "-- services (ipin-hq / ipin-gateway / nginx)"
if command -v systemctl >/dev/null 2>&1; then
  for s in ipin-hq ipin-gateway nginx; do
    echo "$s: $(systemctl is-active "$s" 2>/dev/null || echo unknown)"
  done
else
  echo "systemctl not found (not the HQ host?)"
fi

echo "-- nginx block"
if [ -f "$BLOCK_SRC" ]; then
  echo "prepared block: $BLOCK_SRC ($(wc -c < "$BLOCK_SRC") bytes)"
  grep -qi "x_ipin_token\|x-ipin-token\|http_authorization" "$BLOCK_SRC" \
    && echo "token gate: present in prepared block" \
    || { echo "BLOCKER: token gate missing in prepared block"; [ "$rc" = 0 ] && rc=3; }
else
  echo "BLOCKER: prepared block missing: $BLOCK_SRC"; [ "$rc" = 0 ] && rc=3
fi
if [ -e "$BLOCK_DST" ]; then echo "enabled: yes ($BLOCK_DST)"; else echo "enabled: no (correct while DNS is missing)"; fi
if command -v nginx >/dev/null 2>&1; then nginx -t 2>&1 | tail -2; fi

echo "-- certificate"
if [ -f "$CERT" ]; then
  openssl x509 -in "$CERT" -noout -subject -dates 2>/dev/null
  openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null | tail -1
else
  echo "no cert yet: $CERT (expected while DNS is missing; http-01 needs DNS first)"
fi

echo "-- result"
case "$rc" in
  0) echo "READY: DNS resolves here. Next: run /opt/ipin/enable-public-443.sh, then verify https://$DOMAIN/health plus token gate (no token 401, owner 200) and the existing sites still return 200." ;;
  2) echo "NOT READY (exit 2): DNS blocker only. Nothing was changed by this check." ;;
  *) echo "NOT READY (exit $rc): see BLOCKER lines above. Nothing was changed by this check." ;;
esac
exit "$rc"
