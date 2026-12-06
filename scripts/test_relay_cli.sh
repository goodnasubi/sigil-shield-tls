#!/usr/bin/env bash
# Issue #24: 常駐中継 CLI（shield_relay_server）の外部相互運用試験。
# curl で TLS 1.3 を終端させ、後段の擬似 TCP サーバーが PROXY protocol v2（AUTHORITY=SNI と SSL=TLSv1.3 の TLV）と
# 平文 HTTP/1.1 を受け取ること、480000 バイトの応答が一致すること、上流が無いときに固定の 502 が返ることを確かめる。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

SIGIL_SOURCE="${SIGIL_SOURCE:-${HOME}/workspace/sigil}"
SIGIL_BIN="${SIGIL_BIN:-${SIGIL_SOURCE}/target/release/sigil}"
if [[ ! -x "${SIGIL_BIN}" ]]; then
  echo "Error: Sigil compiler not found at ${SIGIL_BIN}" >&2
  exit 1
fi

work=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT

echo "=== Building shield_relay_server ==="
"${SIGIL_BIN}" build --root sigil sigil/shield_relay_server.sigil main -o "$work/relay"

# 試験用の証明書と鍵（stage7 の相互運用試験と同じ固定の試験用素材。本番では使わない）
python3 - "$work" <<'PY'
import re, sys
src = open('sigil/stage7_interop_server.sigil').read()
def grab(fn):
    m = re.search(r'fn ' + fn + r'\(\).*?return "(.*?)";', src, re.S)
    return m.group(1).encode().decode('unicode_escape')
open(sys.argv[1] + '/chain.pem', 'w').write(grab('get_test_fullchain_pem'))
open(sys.argv[1] + '/key.pem', 'w').write(grab('get_test_pkcs8_pem'))
PY
chmod 600 "$work/key.pem"

# 後段の擬似 TCP サーバー: PROXY v2 ヘッダーを解析して記録し、HTTP 要求を読んで 480000 バイトを返す
cat > "$work/upstream.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1]); log = sys.argv[2]
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', port)); srv.listen(8)
SIG = b'\r\n\r\n\x00\r\nQUIT\n'
def handle(c):
    d = b''
    while len(d) < 16:
        x = c.recv(4096)
        if not x: return
        d += x
    hl = 16 + int.from_bytes(d[14:16], 'big')
    while len(d) < hl or b'\r\n\r\n' not in d[hl:]:
        x = c.recv(4096)
        if not x: break
        d += x
    hdr, http = d[:hl], d[hl:]
    ok = hdr.startswith(SIG) and hdr[12] == 0x21 and b'example.com' in hdr and b'TLSv1.3' in hdr and http.startswith(b'GET / HTTP/1.1\r\n')
    open(log, 'a').write('proxy_v2_ok=%d\n' % ok)
    body = b'0123456789abcdef' * 30000
    c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body)
    c.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_listen() { for _ in $(seq 1 100); do grep -q '待ち受けを開始' "$1" 2>/dev/null && return 0; sleep 0.1; done; echo "relay did not start" >&2; cat "$1" >&2; exit 1; }

UP_PORT=$(free_port); python3 "$work/upstream.py" "$UP_PORT" "$work/upstream.log" & pids+=($!)
sleep 0.3
RELAY_PORT=$(free_port)
args="[--listen,127.0.0.1:${RELAY_PORT},--upstream,127.0.0.1:${UP_PORT},--cert,$work/chain.pem,--key,$work/key.pem,--name,example.com]"
"$work/relay" "$args" > "$work/relay.log" 2>&1 & pids+=($!)
wait_listen "$work/relay.log"

echo "--- Test 1: GET through the relay (PROXY v2 + 480000-byte body) ---"
code=$(curl --noproxy '*' -ks --tlsv1.3 --http1.1 --max-time 60 --resolve "example.com:${RELAY_PORT}:127.0.0.1" \
  -o "$work/body.bin" -w '%{http_code}' "https://example.com:${RELAY_PORT}/")
[[ "$code" == 200 ]] || { echo "Test 1 failed: status $code" >&2; cat "$work/relay.log" >&2; exit 1; }
python3 - "$work/body.bin" <<'PY'
import sys
assert open(sys.argv[1], 'rb').read() == b'0123456789abcdef' * 30000, 'body mismatch'
PY
grep -q 'proxy_v2_ok=1' "$work/upstream.log" || { echo "Test 1 failed: upstream did not see a valid PROXY v2 header" >&2; cat "$work/upstream.log" >&2; exit 1; }
echo "Test 1 passed"

echo "--- Test 2: unregistered SNI is rejected ---"
if curl --noproxy '*' -ks --tlsv1.3 --max-time 30 --resolve "other.test:${RELAY_PORT}:127.0.0.1" -o /dev/null "https://other.test:${RELAY_PORT}/"; then
  echo "Test 2 failed: handshake for an unregistered SNI succeeded" >&2; exit 1
fi
echo "Test 2 passed"

echo "--- Test 3: unreachable upstream gives the fixed 502 ---"
DEAD_PORT=$(free_port); RELAY2_PORT=$(free_port)
args2="[--listen,127.0.0.1:${RELAY2_PORT},--upstream,127.0.0.1:${DEAD_PORT},--cert,$work/chain.pem,--key,$work/key.pem,--name,example.com]"
"$work/relay" "$args2" > "$work/relay2.log" 2>&1 & pids+=($!)
wait_listen "$work/relay2.log"
out=$(curl --noproxy '*' -ks --tlsv1.3 --http1.1 --max-time 30 --resolve "example.com:${RELAY2_PORT}:127.0.0.1" -w '\n%{http_code}' "https://example.com:${RELAY2_PORT}/")
[[ "${out##*$'\n'}" == 502 && "$out" == *"502 Bad Gateway"* ]] || { echo "Test 3 failed: $out" >&2; exit 1; }
echo "Test 3 passed"

echo "--- Test 5: HelloRetryRequest (client key share for an unsupported group first) ---"
if command -v openssl >/dev/null 2>&1; then
  out=$(printf 'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | timeout 60 openssl s_client -connect "127.0.0.1:${RELAY_PORT}" -servername example.com -tls1_3 -groups secp384r1:X25519 -ign_eof 2>&1 || true)
  [[ "$out" == *"HTTP/1.1 200 OK"* ]] || { echo "Test 5 failed: no 200 after HRR" >&2; echo "$out" | head -40 >&2; cat "$work/relay.log" >&2; exit 1; }
  echo "Test 5 passed"
else
  echo "Test 5 skipped (openssl not found)"
fi

echo "--- Test 6: ClientHello split across two TLS records ---"
cat > "$work/split_proxy.py" <<'PY'
import socket, sys, threading
lport = int(sys.argv[1]); tport = int(sys.argv[2])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', lport)); srv.listen(8)
def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def handle(c):
    t = socket.create_connection(('127.0.0.1', tport))
    d = b''
    while len(d) < 5 or len(d) < 5 + int.from_bytes(d[3:5], 'big'):
        x = c.recv(65536)
        if not x: return
        d += x
    n = 5 + int.from_bytes(d[3:5], 'big'); rec, rest = d[:n], d[n:]
    pl = rec[5:]; h = len(pl) // 2
    t.sendall(rec[:3] + h.to_bytes(2, 'big') + pl[:h] + rec[:3] + (len(pl) - h).to_bytes(2, 'big') + pl[h:] + rest)
    threading.Thread(target=pump, args=(c, t), daemon=True).start()
    pump(t, c)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
SPLIT_PORT=$(free_port)
python3 "$work/split_proxy.py" "$SPLIT_PORT" "$RELAY_PORT" & pids+=($!)
sleep 0.3
code=$(curl --noproxy '*' -ks --tlsv1.3 --http1.1 --max-time 60 --resolve "example.com:${SPLIT_PORT}:127.0.0.1" \
  -o "$work/body2.bin" -w '%{http_code}' "https://example.com:${SPLIT_PORT}/")
[[ "$code" == 200 ]] || { echo "Test 6 failed: status $code" >&2; cat "$work/relay.log" >&2; exit 1; }
cmp -s "$work/body.bin" "$work/body2.bin" || { echo "Test 6 failed: body mismatch" >&2; exit 1; }
echo "Test 6 passed"

echo "--- Test 7: concurrent handshakes do not multiply the CPU time (Issue #27) ---"
CONC_PORT=$(free_port)
cargs="[--listen,127.0.0.1:${CONC_PORT},--upstream,127.0.0.1:${UP_PORT},--cert,$work/chain.pem,--key,$work/key.pem,--name,example.com,--max-handshaking=32,--max-handshaking-per-source=32,--max-connections-per-source=32,--handshake-timeout=60]"
"$work/relay" "$cargs" > "$work/relay3.log" 2>&1 & conc_pid=$!; pids+=($conc_pid)
wait_listen "$work/relay3.log"
python3 - "$conc_pid" "$CONC_PORT" <<'PY'
import socket, ssl, sys, threading, os
pid, port = int(sys.argv[1]), int(sys.argv[2])
def cpu():
    f = open('/proc/%d/stat' % pid).read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf('SC_CLK_TCK')
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
def hs(res, i):
    try:
        s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=90), server_hostname='example.com')
        res[i] = True; s.close()
    except Exception:
        res[i] = False
def run(n):
    res = [None] * n; c0 = cpu()
    th = [threading.Thread(target=hs, args=(res, i)) for i in range(n)]
    [t.start() for t in th]; [t.join() for t in th]
    assert all(res), 'handshake failed: %r' % res
    return cpu() - c0
one = min(run(1) for _ in range(2))
n = 6
many = run(n)
print('cpu: 1 handshake = %.2fs, %d concurrent = %.2fs (%.2f per handshake)' % (one, n, many, many / n))
# 同時に重ねても 1 件あたりの CPU 時間が 2.5 倍以内（修正前は 2 件でも約 5 倍）
assert many <= 2.5 * n * one, 'concurrent handshakes cost too much CPU'
PY
echo "Test 7 passed"

echo "--- Test 4: invalid arguments are refused at startup ---"
set +e
"$work/relay" "[--listen,127.0.0.1:1,--upstream,backend.internal:80,--cert,x,--key,y,--name,example.com]" > "$work/bad.log" 2>&1
rc=$?
set -e
[[ $rc -eq 2 ]] || { echo "Test 4 failed: exit code $rc" >&2; cat "$work/bad.log" >&2; exit 1; }
echo "Test 4 passed"

echo "Relay CLI interop tests passed."
